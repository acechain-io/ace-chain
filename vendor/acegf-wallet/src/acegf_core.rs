// src/acegf_core.rs
//
// Core cryptographic operations for ACE-GF.
//
// Uses canonical REV-based sealed flow for wallet generation and recovery.

use crate::acegf::CryptoError;
use crate::acegf_structs::AcegfError;
use crate::acegf_structs::CryptoEntity;
use crate::pqclean_ffi::MlDsa44;
use crate::utils::acegf_rev_generator::AccountType;
use crate::utils::passphrase_sealing_util::MnemonicSealError;
use crate::utils::passphrase_sealing_util::PassphraseSealingUtil;
use base64ct::Base64;
use base64ct::Encoding;
use bech32::ToBase32;
use bech32::Variant;
use bip39::Language;
use bip39::Mnemonic;
use ed25519_dalek::SigningKey;
use ed25519_dalek::VerifyingKey;
use hkdf::Hkdf;
use sha2::Sha256;
use sha3::Digest;
use sha3::Keccak256;
use sha3::Sha3_256;
use std::error::Error;
use x25519_dalek::PublicKey as XPublic;
use x25519_dalek::StaticSecret;
use zeroize::Zeroize;
use zeroize::Zeroizing;

// For WASM: use k256 (pure Rust)
use k256::ecdsa::SigningKey as K256SigningKey;

use crate::acegf_structs::SchemeSeeds;

pub struct ACEGFCore;

impl ACEGFCore {
    const ED25519_SOLANA_INFO_SEALED: &'static [u8] = b"ACEGF-V1-ED25519-SOLANA";
    const ED25519_POLKADOT_INFO_SEALED: &'static [u8] = b"ACEGF-V1-ED25519-POLKADOT";
    const SECP256K1_EVM_INFO_SEALED: &'static [u8] = b"ACEGF-V1-SECP256K1-EVM";
    const SECP256K1_BTC_INFO_SEALED: &'static [u8] = b"ACEGF-V1-SECP256K1-BTC";
    const SECP256K1_COSMOS_INFO_SEALED: &'static [u8] = b"ACEGF-V1-SECP256K1-COSMOS";
    const SECP256K1_TRON_INFO_SEALED: &'static [u8] = b"ACEGF-V1-SECP256K1-TRON";
    const X25519_INFO_SEALED: &'static [u8] = b"ACEGF-V1-X25519-IDENTITY";
    const ML_DSA_INFO_SEALED: &'static [u8] = b"ACEGF-V1-ML-DSA-44-PQC-IDENTITY";
    const SLH_DSA_SHA2_128S_INFO_SEALED: &'static [u8] =
        b"ACEGF-V1-SLH-DSA-SHA2-128S-PQC-IDENTITY";
    const ML_KEM_INFO_SEALED: &'static [u8] = b"ACEGF-V1-ML-KEM-768-PQC-IDENTITY";

    /// Reject an empty passphrase, or one containing NUL, at wallet creation.
    ///
    /// `base_key = Argon2id(passphrase, SALT_GLOBAL)`, so an empty passphrase
    /// makes it a single published constant: the sealing key is the same for
    /// every such wallet and anyone can compute it, which leaves the 24-word
    /// mnemonic carrying the wallet outright with no second factor at all.
    ///
    /// Creation and re-sealing (passphrase change) only. Unsealing does not
    /// run this, so wallets already made with an empty passphrase still open.
    fn validate_new_passphrase(
        passphrase: &str,
        secondary_passphrase: Option<&str>,
    ) -> Result<(), AcegfError> {
        if passphrase.is_empty() && secondary_passphrase.map_or(true, str::is_empty) {
            return Err(AcegfError::EmptyPassphrase);
        }
        // NUL separates the primary and secondary passphrase in the sealing
        // input, so `("a\0b", None)` would seal exactly like `("a", Some("b"))`.
        if passphrase.contains('\0') || secondary_passphrase.map_or(false, |s| s.contains('\0')) {
            return Err(AcegfError::PassphraseContainsNul);
        }
        Ok(())
    }

    fn new_identity_material16(_account_type: u8) -> Result<Zeroizing<[u8; 16]>, AcegfError> {
        let mut material = [0u8; 16];
        getrandom::getrandom(&mut material).map_err(|_| AcegfError::Internal)?;
        Ok(Zeroizing::new(material))
    }

    fn derive_seeds_from_sealed_passphrase(
        sealed: &[u8; 32],
        passphrase: &str,
        secondary_passphrase: Option<&str>,
    ) -> Result<SchemeSeeds, AcegfError> {
        let full_passphrase =
            PassphraseSealingUtil::combine_passphrase(passphrase, secondary_passphrase);
        let material =
            PassphraseSealingUtil::unseal_identity_material(sealed, full_passphrase.as_bytes())?;
        Self::derive_from_material16(&*material)
    }

    fn derive_seeds_from_sealed_base_key(
        sealed: &[u8; 32],
        base_key: &[u8; 32],
    ) -> Result<SchemeSeeds, AcegfError> {
        let material =
            PassphraseSealingUtil::unseal_identity_material_with_base_key(sealed, base_key)?;
        Self::derive_from_material16(&*material)
    }

    pub fn generate_ace_internal_with_type(
        passphrase: &str,
        secondary_passphrase: Option<&str>,
        account_type: u8,
    ) -> Result<CryptoEntity, AcegfError> {
        Self::validate_new_passphrase(passphrase, secondary_passphrase)?;
        let material = Self::new_identity_material16(account_type)?;
        let full_passphrase =
            PassphraseSealingUtil::combine_passphrase(passphrase, secondary_passphrase);
        let sealed =
            PassphraseSealingUtil::seal_identity_material(&*material, full_passphrase.as_bytes())?;
        let mnemonic_str = Mnemonic::from_entropy(&sealed)
            .map_err(|_| AcegfError::Internal)?
            .to_string();
        let mut seeds = Self::derive_from_material16(&*material)?;

        match Self::generate_crypto_entity(&mut seeds) {
            Ok(mut entity) => {
                entity.mnemonic = Zeroizing::new(mnemonic_str);
                Ok(entity)
            }
            Err(e) => Err(e),
        }
    }

    /// Compute xid: permanent wallet fingerprint from rev32 (sealed mnemonic entropy).
    /// xid = hex(SHA3-256(sealed || "acegf:xid"))
    pub fn compute_xid(sealed: &[u8; 32]) -> String {
        let mut hasher = Sha3_256::new();
        hasher.update(sealed);
        hasher.update(b"acegf:xid");
        hex::encode(hasher.finalize())
    }

    pub fn generate_ace_internal(
        passphrase: &str,
        secondary_passphrase: Option<&str>,
    ) -> Result<CryptoEntity, AcegfError> {
        Self::validate_new_passphrase(passphrase, secondary_passphrase)?;
        let material = Self::new_identity_material16(AccountType::Standard as u8)?;
        let full_passphrase =
            PassphraseSealingUtil::combine_passphrase(passphrase, secondary_passphrase);
        let sealed =
            PassphraseSealingUtil::seal_identity_material(&*material, full_passphrase.as_bytes())?;
        let mnemonic_str = Mnemonic::from_entropy(&sealed)
            .map_err(|_| AcegfError::Internal)?
            .to_string();
        let xid = Self::compute_xid(&sealed);
        let mut seeds = Self::derive_from_material16(&*material)?;

        match Self::generate_crypto_entity(&mut seeds) {
            Ok(mut entity) => {
                entity.mnemonic = Zeroizing::new(mnemonic_str);
                entity.xid = xid;
                Ok(entity)
            }
            Err(e) => Err(e),
        }
    }

    pub fn generate_crypto_entity(seeds: &mut SchemeSeeds) -> Result<CryptoEntity, AcegfError> {
        // Derive all addresses with proper error propagation
        let evm_address = Self::derive_evm_address(&seeds.secp256k1_evm)
            .map_err(|_| AcegfError::AddressDerivationFailed)?;
        let bitcoin_address = Self::derive_btc_taproot_address(&seeds.secp256k1_btc)
            .map_err(|_| AcegfError::AddressDerivationFailed)?;
        let solana_address = Self::derive_solana_address(&seeds.ed25519_solana)
            .map_err(|_| AcegfError::AddressDerivationFailed)?;
        let cosmos_address = Self::derive_cosmos_address(&seeds.secp256k1_cosmos)
            .map_err(|_| AcegfError::AddressDerivationFailed)?;
        let tron_address = Self::derive_tron_address(&seeds.secp256k1_tron)
            .map_err(|_| AcegfError::AddressDerivationFailed)?;
        let polkadot_address = Self::derive_polkadot_address(&seeds.ed25519_polkadot)
            .map_err(|_| AcegfError::AddressDerivationFailed)?;
        let x25519 = Self::derive_x25519_public(&seeds.x25519)
            .map_err(|_| AcegfError::AddressDerivationFailed)?;
        // PQC address is allowed to fail gracefully (returns message for unsupported platforms)
        let xaddress = Self::derive_pqc_address(&seeds.ml_dsa_44);
        // ML-KEM-768 public key: fail gracefully, matching the xaddress path.
        let xkem = Self::derive_ml_kem_768_public(&seeds.ml_kem_768)
            .unwrap_or_else(|_| Self::PQC_NOT_AVAILABLE_MESSAGE.to_string());

        let entity = CryptoEntity {
            evm_address,
            bitcoin_address,
            solana_address,
            cosmos_address,
            tron_address,
            polkadot_address,
            xaddress,
            x25519,
            xkem,
            ..Default::default()
        };

        Self::clear_scheme_seeds(seeds);

        Ok(entity)
    }

    pub fn to_checksum_address(address: &str) -> String {
        let addr_lower = address.strip_prefix("0x").unwrap_or(address).to_lowercase();

        let mut hasher = Keccak256::new();
        hasher.update(addr_lower.as_bytes());
        let hash = hasher.finalize();
        let hash_hex = hex::encode(hash);

        let mut checksum_addr = String::with_capacity(42);
        checksum_addr.push_str("0x");

        for (i, c) in addr_lower.chars().enumerate() {
            if c.is_numeric() {
                checksum_addr.push(c);
            } else {
                let hash_char_val = u8::from_str_radix(&hash_hex[i..i + 1], 16).unwrap_or(0);
                if hash_char_val >= 8 {
                    checksum_addr.push(c.to_ascii_uppercase());
                } else {
                    checksum_addr.push(c);
                }
            }
        }
        checksum_addr
    }

    pub fn derive_x25519_public(
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        if seed.len() != 32 {
            return Err("Invalid X25519 seed length: expected 32 bytes".into());
        }

        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&**seed);

        let secret = StaticSecret::from(bytes);

        let public = XPublic::from(&secret);

        let pub_base64 = Base64::encode_string(public.as_bytes());

        Ok(pub_base64)
    }

    /// Derive the Base64-encoded ML-KEM-768 encapsulation (public) key
    /// from a 64-byte seed (`d || z`, per FIPS 203).
    ///
    /// This is the post-quantum analogue of `derive_x25519_public`: it returns
    /// a Base64 string that callers publish as the wallet's KEM identity
    /// (`xkem`). Interface shape mirrors `derive_x25519_public` exactly —
    /// same error type, same encoding, same ownership semantics — so KEM
    /// can be used interchangeably alongside X25519 at every layer.
    pub fn derive_ml_kem_768_public(
        seed: &Zeroizing<[u8; 64]>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        use crate::pqclean_ffi::MlKem768;

        if seed.len() != 64 {
            return Err("Invalid ML-KEM-768 seed length: expected 64 bytes".into());
        }

        let (ek_bytes, _dk) = MlKem768::keypair_from_seed(&**seed)
            .map_err(|e| format!("ML-KEM-768 keygen failed: {}", e))?;

        Ok(Base64::encode_string(&ek_bytes))
    }

    /// Shown when PQC is unavailable
    pub const PQC_NOT_AVAILABLE_MESSAGE: &'static str =
        "Please install Yallet app on your mobile device to support PQC, see https://yallet.xyz.";

    /// Byte-for-byte port of ACE Chain's `xaddress_hash()`.
    ///
    /// Kept as a named function rather than inlined so the equivalence is
    /// testable on its own — see `xaddress_hash_matches_ace_chain` below,
    /// which pins the exact bytes the chain computes.
    pub fn xaddress_hash(ml_dsa_pubkey: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"ace-xaddress-v1");
        hasher.update(ml_dsa_pubkey);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    }

    /// Derive the PQC address (`xaddress`) from the ML-DSA-44 seed.
    ///
    /// The 32 bytes under the bech32m envelope MUST equal ACE Chain's
    /// `xaddress_hash()`:
    ///
    /// ```text
    /// SHA-256("ace-xaddress-v1" || ml_dsa_44_pubkey)
    /// ```
    ///
    /// The chain enforces this when binding an address — `ace-engine`'s
    /// executor recomputes `xaddress_hash(pk)` and rejects the binding if it
    /// does not match the declared value — and indexes accounts by exactly
    /// those 32 bytes. An earlier revision hashed with Keccak256 and truncated
    /// to 20 bytes, which produced an address that looked plausible but could
    /// never be registered on chain and could not be resolved against the
    /// chain's xaddress index.
    ///
    /// bech32m is a display envelope only; decoding it yields the same 32
    /// bytes the chain stores, so the two sides round-trip.
    ///
    /// Do not change the domain tag or the hash without changing ACE Chain
    /// first — the chain is the authority here, not this crate.
    /// See `ace-runtime/src/crypto/legacy.rs::xaddress_hash` in ACE Chain.
    pub fn derive_pqc_address(pqc_seed: &Zeroizing<[u8; 32]>) -> String {
        // Try to derive a PQC address
        // - Native: PQClean C
        // - WASM: return hint (pure-Rust PQC API still unstable)
        match MlDsa44::keypair_from_seed(&pqc_seed) {
            Ok((pk, _sk)) => {
                let fingerprint = Self::xaddress_hash(&pk);

                bech32::encode("acegf", fingerprint.to_base32(), Variant::Bech32m)
                    .unwrap_or_else(|_| Self::PQC_NOT_AVAILABLE_MESSAGE.to_string())
            }
            Err(_) => {
                // PQC keygen failed (e.g. WASM) — return hint
                Self::PQC_NOT_AVAILABLE_MESSAGE.to_string()
            }
        }
    }
    pub fn derive_polkadot_address(seed: &Zeroizing<[u8; 32]>) -> Result<String, Box<dyn Error>> {
        let signing_key = SigningKey::from_bytes(&**seed);
        let public_bytes = signing_key.verifying_key().to_bytes();

        let mut payload = Vec::with_capacity(35);
        payload.push(0x00);
        payload.extend_from_slice(&public_bytes);

        use blake2::{Blake2b512, Digest as BlakeDigest};
        let mut hasher = Blake2b512::new();
        hasher.update(b"SS58PRE");
        hasher.update(&payload);
        let hash = hasher.finalize();

        payload.extend_from_slice(&hash[0..2]);

        Ok(bs58::encode(payload).into_string())
    }

    // Cosmos address derivation - use k256 for WASM compatibility
    pub fn derive_cosmos_address(seed: &Zeroizing<[u8; 32]>) -> Result<String, Box<dyn Error>> {
        let signing_key = K256SigningKey::from_bytes((&**seed).into())
            .map_err(|e| format!("Invalid secp256k1 key: {}", e))?;
        let verifying_key = signing_key.verifying_key();
        let public_key_point = verifying_key.to_encoded_point(true); // compressed
        let serialized_pk = public_key_point.as_bytes();

        let sha_hash = sha2::Sha256::digest(serialized_pk);
        let mut ripemd = ripemd::Ripemd160::new();
        ripemd.update(sha_hash);
        let fingerprint = ripemd.finalize();

        Ok(bech32::encode(
            "cosmos",
            fingerprint.to_base32(),
            bech32::Variant::Bech32,
        )?)
    }

    /// Derive a Tron address from a secp256k1 seed.
    ///
    /// Algorithm:
    ///   1. Derive uncompressed public key (65 bytes: 0x04 || 64B)
    ///   2. Keccak256(pubkey[1..]) → take last 20 bytes  (identical to ETH)
    ///   3. Prepend 0x41 → 21-byte raw address
    ///   4. checksum = SHA256(SHA256(raw))[..4]
    ///   5. Base58(raw || checksum) → starts with "T"
    pub fn derive_tron_address(
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        use sha2::{Digest as _, Sha256};

        let signing_key = K256SigningKey::from_bytes((&**seed).into())
            .map_err(|e| format!("Invalid secp256k1 key: {}", e))?;
        let verifying_key = signing_key.verifying_key();
        let public_key_point = verifying_key.to_encoded_point(false); // uncompressed
        let serialized_pk = public_key_point.as_bytes();

        // Same Keccak step as ETH
        let hash = Keccak256::digest(&serialized_pk[1..]);
        let addr20 = &hash[12..]; // last 20 bytes

        // 21-byte raw address: Tron mainnet prefix 0x41
        let mut raw = [0u8; 21];
        raw[0] = 0x41;
        raw[1..].copy_from_slice(addr20);

        // Double-SHA256 checksum (first 4 bytes)
        let first = Sha256::digest(&raw);
        let second = Sha256::digest(&first);
        let checksum = &second[..4];

        // Base58Check: raw(21) || checksum(4)
        let mut payload = [0u8; 25];
        payload[..21].copy_from_slice(&raw);
        payload[21..].copy_from_slice(checksum);

        Ok(bs58::encode(&payload).into_string())
    }

    // EVM address derivation - use k256 for WASM compatibility
    pub fn derive_evm_address(
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        if seed.len() != 32 {
            return Err("Invalid EVM seed length".into());
        }

        let signing_key = K256SigningKey::from_bytes((&**seed).into())
            .map_err(|e| format!("Invalid secp256k1 key: {}", e))?;
        let verifying_key = signing_key.verifying_key();
        let public_key_point = verifying_key.to_encoded_point(false); // uncompressed
        let serialized_pk = public_key_point.as_bytes();

        // Skip the 0x04 prefix byte for Keccak hash
        let hash = Keccak256::digest(&serialized_pk[1..]);
        let address_bytes = &hash[12..];
        let raw_address = hex::encode(address_bytes);

        Ok(Self::to_checksum_address(&raw_address))
    }

    // Bitcoin Taproot address - mainnet
    pub fn derive_btc_taproot_address(
        corrected_sk_bytes: &Zeroizing<[u8; 32]>,
    ) -> Result<String, Box<dyn Error>> {
        Self::derive_btc_taproot_address_for_network(corrected_sk_bytes, false)
    }

    /// BIP-86 key-path-only Taproot address (no script tree).
    ///
    /// One implementation for native and WASM builds. The internal key is the
    /// BIP-340 x-only key, i.e. the point lifted to even y, and the output key
    /// is `Q = P + tagged_hash("TapTweak", P.x) * G` per BIP-341.
    pub fn derive_btc_taproot_address_for_network(
        corrected_sk_bytes: &Zeroizing<[u8; 32]>,
        testnet: bool,
    ) -> Result<String, Box<dyn Error>> {
        use k256::elliptic_curve::sec1::ToEncodedPoint;
        use k256::elliptic_curve::PrimeField;
        use k256::{ProjectivePoint, Scalar};

        let signing_key = k256::schnorr::SigningKey::from_bytes(&**corrected_sk_bytes)
            .map_err(|e| format!("Invalid secp256k1 key: {}", e))?;
        let internal = signing_key.verifying_key();
        let internal_x = internal.to_bytes();

        let tag = Sha256::digest(b"TapTweak");
        let tweak = Sha256::new()
            .chain_update(tag)
            .chain_update(tag)
            .chain_update(internal_x)
            .finalize();
        let tweak = Option::<Scalar>::from(Scalar::from_repr(tweak))
            .ok_or("Taproot tweak is not a valid scalar")?;

        let output = (ProjectivePoint::from(*internal.as_affine())
            + ProjectivePoint::GENERATOR * tweak)
            .to_affine();
        let output_x = output.to_encoded_point(false);
        let output_x = output_x.x().ok_or("Taproot output key is the identity")?;

        let mut data = vec![bech32::u5::try_from_u8(1)?];
        data.extend(output_x.to_base32());
        let hrp = if testnet { "tb" } else { "bc" };
        Ok(bech32::encode(hrp, data, Variant::Bech32m)?)
    }

    pub fn derive_solana_address(
        seed: &Zeroizing<[u8; 32]>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        if seed.len() != 32 {
            return Err("Invalid Solana seed length: expected 32 bytes".into());
        }

        let signing_key = SigningKey::from_bytes(&**seed);

        let verifying_key: VerifyingKey = signing_key.verifying_key();

        let address = bs58::encode(verifying_key.to_bytes()).into_string();

        Ok(address)
    }

    pub fn change_passphrase_internal(
        mnemonic_str: &str,
        old_passphrase: &str,
        new_passphrase: &str,
        secondary_passphrase: Option<&str>,
    ) -> Result<String, Box<dyn Error>> {
        Self::change_passphrase_internal_mixed(
            mnemonic_str,
            old_passphrase,
            new_passphrase,
            secondary_passphrase,
            secondary_passphrase,
        )
    }

    /// Change passphrase for wallets created WITHOUT secondary (e.g. extension via generate_wasm).
    /// Unseals with (existing_passphrase, None), seals with (new_passphrase, Some(admin_factor)).
    ///
    /// **Invariant: same root or fail.** The root secret is only decrypted and re-encrypted;
    /// no new randomness. So (newMnemonic, newPassphrase, admin_factor) must unseal to the **same**
    /// root → same addresses as wallet-1. Wrong (newPassphrase, admin_factor) → unseal fails.
    /// There is no code path that produces a different address set from the new mnemonic.
    pub fn change_passphrase_add_admin_internal(
        mnemonic_str: &str,
        existing_passphrase: &str,
        new_passphrase: &str,
        admin_factor: &str,
    ) -> Result<String, Box<dyn Error>> {
        let old_secondary: Option<&str> = None;
        let new_secondary: Option<&str> = if admin_factor.is_empty() {
            None
        } else {
            Some(admin_factor)
        };
        Self::change_passphrase_internal_mixed(
            mnemonic_str,
            existing_passphrase,
            new_passphrase,
            old_secondary,
            new_secondary,
        )
    }

    /// Unseal with (old_passphrase, old_secondary), re-seal same root with (new_passphrase, new_secondary).
    /// Returns new mnemonic encoding the same root; recovery must use (new_passphrase, new_secondary).
    fn change_passphrase_internal_mixed(
        mnemonic_str: &str,
        old_passphrase: &str,
        new_passphrase: &str,
        old_secondary: Option<&str>,
        new_secondary: Option<&str>,
    ) -> Result<String, Box<dyn Error>> {
        Self::validate_new_passphrase(new_passphrase, new_secondary)?;
        let sealed = Self::decode_mnemonic_to_sealed(mnemonic_str).map_err(|e| {
            Box::new(CryptoError::InternalError(format!("{:?}", e))) as Box<dyn Error>
        })?;
        let old_full = PassphraseSealingUtil::combine_passphrase(old_passphrase, old_secondary);
        let material =
            PassphraseSealingUtil::unseal_identity_material(&sealed, old_full.as_bytes()).map_err(
                |e| Box::new(CryptoError::InternalError(format!("{:?}", e))) as Box<dyn Error>,
            )?;
        let new_full = PassphraseSealingUtil::combine_passphrase(new_passphrase, new_secondary);
        let resealed =
            PassphraseSealingUtil::seal_identity_material(&*material, new_full.as_bytes())
                .map_err(|e| {
                    Box::new(CryptoError::InternalError(format!("{:?}", e))) as Box<dyn Error>
                })?;
        Ok(Mnemonic::from_entropy(&resealed)?.to_string())
    }

    /// Unseal mnemonic with a pre-derived base_key and return SchemeSeeds.
    /// This avoids running Argon2 again — the caller already has the base_key.
    /// Used by PRF-backed signing path where JS passes PRF key → WASM runs Argon2 once → reuses base_key.
    pub fn unseal_to_seeds(
        mnemonic: &str,
        passphrase: &str,
        secondary_passphrase: Option<&str>,
    ) -> Result<SchemeSeeds, AcegfError> {
        let sealed =
            Self::decode_mnemonic_to_sealed(mnemonic).map_err(|_| AcegfError::InvalidFormat)?;
        Self::derive_seeds_from_sealed_passphrase(&sealed, passphrase, secondary_passphrase)
    }

    pub fn unseal_to_seeds_with_base_key(
        mnemonic: &str,
        base_key: &[u8; 32],
    ) -> Result<SchemeSeeds, Box<dyn Error>> {
        let sealed = Self::decode_mnemonic_to_sealed(mnemonic)
            .map_err(|e| format!("Decode mnemonic failed: {:?}", e))?;
        let seeds = Self::derive_seeds_from_sealed_base_key(&sealed, base_key)?;
        Ok(seeds)
    }

    pub fn view_wallet_internal(
        mnemonic_input: &str,
        passphrase: &str,
        secondary_passphrase: Option<&str>,
    ) -> Result<CryptoEntity, AcegfError> {
        let sealed = Self::decode_mnemonic_to_sealed(mnemonic_input)
            .map_err(|_| AcegfError::InvalidFormat)?;
        let xid = Self::compute_xid(&sealed);
        let mut seeds =
            Self::derive_seeds_from_sealed_passphrase(&sealed, passphrase, secondary_passphrase)?;

        match Self::generate_crypto_entity(&mut seeds) {
            Ok(mut entity) => {
                entity.mnemonic = Zeroizing::new(mnemonic_input.to_string());
                entity.xid = xid;
                Ok(entity)
            }
            Err(e) => Err(e),
        }
    }

    /// View wallet using a pre-derived base_key (PRF path, skips Argon2)
    pub fn view_wallet_with_base_key(
        mnemonic_input: &str,
        base_key: &[u8; 32],
    ) -> Result<CryptoEntity, Box<dyn Error>> {
        let sealed = Self::decode_mnemonic_to_sealed(mnemonic_input)
            .map_err(|e| Box::new(e) as Box<dyn Error>)?;
        let xid = Self::compute_xid(&sealed);
        let mut seeds = Self::unseal_to_seeds_with_base_key(mnemonic_input, base_key)?;

        match Self::generate_crypto_entity(&mut seeds) {
            Ok(mut entity) => {
                entity.mnemonic = Zeroizing::new(mnemonic_input.to_string());
                entity.xid = xid;
                Ok(entity)
            }
            Err(e) => Err(Box::new(e) as Box<dyn Error>),
        }
    }

    fn derive_from_material16(material: &[u8; 16]) -> Result<SchemeSeeds, AcegfError> {
        let root_bytes = material;
        Ok(SchemeSeeds {
            ed25519_solana: Self::derive_ed25519_solana_seed_from_material16(root_bytes)?,
            ed25519_polkadot: Self::derive_ed25519_polkadot_seed_from_material16(root_bytes)?,
            secp256k1_evm: Self::derive_secp256k1_evm_seed_from_material16(root_bytes)?,
            secp256k1_btc: Self::derive_secp256k1_btc_seed_from_material16(root_bytes)?,
            secp256k1_cosmos: Self::derive_secp256k1_cosmos_seed_from_material16(root_bytes)?,
            secp256k1_tron: Self::derive_secp256k1_tron_seed_from_material16(root_bytes)?,
            x25519: Self::derive_x25519_seed_from_material16(root_bytes)?,
            ml_dsa_44: Self::derive_ml_dsa_seed_from_material16(root_bytes)?,
            slh_dsa_sha2_128s: Self::derive_slh_dsa_sha2_128s_seed_from_material16(root_bytes)?,
            ml_kem_768: Self::derive_ml_kem_seed_from_material16(root_bytes)?,
        })
    }

    // =========================================================================
    // REV32 / Context Derivation Helpers
    // =========================================================================

    /// Private helper: HKDF-SHA256 expand with optional context appended to info.
    ///
    /// When `context` is empty, output is identical to using `base_info` alone.
    /// When non-empty, context bytes are appended to
    /// the info label, producing a cryptographically independent output.
    fn hkdf_expand_with_context(
        ikm: &[u8],
        base_info: &[u8],
        context: &[u8],
        output: &mut [u8; 32],
    ) -> Result<(), AcegfError> {
        if context.is_empty() {
            Hkdf::<Sha256>::new(None, ikm)
                .expand(base_info, output)
                .map_err(|_| AcegfError::KdfError)
        } else {
            let mut info = base_info.to_vec();
            info.push(b':');
            info.extend_from_slice(context);
            Hkdf::<Sha256>::new(None, ikm)
                .expand(&info, output)
                .map_err(|_| AcegfError::KdfError)
        }
    }

    /// Build a canonical vault context string from an array of segments.
    ///
    /// Segments are sorted lexicographically and joined with `:`, ensuring
    /// deterministic output regardless of caller-supplied order.
    ///
    /// Returns an empty string when the input is empty
    /// (personal wallet — no context).
    ///
    /// # Examples
    /// ```
    /// use acegf::acegf_core::ACEGFCore;
    /// // Order doesn't matter — same segments always produce the same context
    /// let ctx1 = ACEGFCore::build_vault_context(&["OperatingFund", "corp-abc", "0"]);
    /// let ctx2 = ACEGFCore::build_vault_context(&["0", "corp-abc", "OperatingFund"]);
    /// assert_eq!(ctx1, ctx2); // "0:OperatingFund:corp-abc"
    /// ```
    pub fn build_vault_context(segments: &[&str]) -> String {
        if segments.is_empty() {
            return String::new();
        }
        let mut sorted: Vec<&str> = segments.to_vec();
        sorted.sort();
        sorted.join(":")
    }

    /// REV32 info strings for domain-separated derivation
    const ED25519_SOLANA_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-ED25519-SOLANA";
    const ED25519_POLKADOT_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-ED25519-POLKADOT";
    const SECP256K1_EVM_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-SECP256K1-EVM";
    const SECP256K1_BTC_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-SECP256K1-BTC";
    const SECP256K1_COSMOS_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-SECP256K1-COSMOS";
    const SECP256K1_TRON_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-SECP256K1-TRON";
    const X25519_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-X25519-IDENTITY";
    const ML_DSA_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-ML-DSA-44-PQC-IDENTITY";
    const SLH_DSA_SHA2_128S_INFO_REV32: &'static [u8] =
        b"ACEGF-REV32-V1-SLH-DSA-SHA2-128S-PQC-IDENTITY";
    const ML_KEM_INFO_REV32: &'static [u8] = b"ACEGF-REV32-V1-ML-KEM-768-PQC-IDENTITY";

    /// Derive scheme seeds from REV32 (32-byte root entropy) with optional vault context.
    ///
    /// This uses the identity root derived from (REV32 + password) for key derivation.
    /// The identity_root is computed as: HKDF(Kmaster, "acegf:identity:root")
    /// where Kmaster = Argon2id(password, salt_from_rev32)
    ///
    /// When non-empty, each chain's HKDF info label is extended with the context,
    /// producing cryptographically isolated keys per vault.
    pub(crate) fn derive_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<SchemeSeeds, AcegfError> {
        Ok(SchemeSeeds {
            ed25519_solana: Self::derive_ed25519_solana_seed_from_rev32_with_context(
                identity_root,
                context,
            )?,
            ed25519_polkadot: Self::derive_ed25519_polkadot_seed_from_rev32_with_context(
                identity_root,
                context,
            )?,
            secp256k1_evm: Self::derive_secp256k1_evm_seed_from_rev32_with_context(
                identity_root,
                context,
            )?,
            secp256k1_btc: Self::derive_secp256k1_btc_seed_from_rev32_with_context(
                identity_root,
                context,
            )?,
            secp256k1_cosmos: Self::derive_secp256k1_cosmos_seed_from_rev32_with_context(
                identity_root,
                context,
            )?,
            secp256k1_tron: Self::derive_secp256k1_tron_seed_from_rev32_with_context(
                identity_root,
                context,
            )?,
            x25519: Self::derive_x25519_seed_from_rev32_with_context(identity_root, context)?,
            ml_dsa_44: Self::derive_ml_dsa_seed_from_rev32_with_context(identity_root, context)?,
            slh_dsa_sha2_128s: Self::derive_slh_dsa_sha2_128s_seed_from_rev32_with_context(
                identity_root,
                context,
            )?,
            ml_kem_768: Self::derive_ml_kem_seed_from_rev32_with_context(identity_root, context)?,
        })
    }

    /// Unified view wallet entrypoint.
    ///
    /// Empty context → sealed/material16 path (standard wallet addresses).
    /// Non-empty context → REV32 path: sealed bytes used as per-wallet salt for Argon2,
    /// then identity_root → context-isolated seeds. Mirrors the signing path in evm_signer
    /// and solana_signer so view and sign always produce consistent addresses.
    pub fn view_wallet_unified_with_context(
        mnemonic_input: &str,
        passphrase: &str,
        secondary_passphrase: Option<&str>,
        context_info: &str,
    ) -> Result<CryptoEntity, AcegfError> {
        if context_info.is_empty() {
            return Self::view_wallet_internal(mnemonic_input, passphrase, secondary_passphrase);
        }

        let sealed = Self::decode_mnemonic_to_sealed(mnemonic_input)
            .map_err(|_| AcegfError::InvalidFormat)?;
        let xid = Self::compute_xid(&sealed);
        let full_passphrase =
            PassphraseSealingUtil::combine_passphrase(passphrase, secondary_passphrase);
        let identity_root = PassphraseSealingUtil::derive_context_identity_root_from_passphrase(
            full_passphrase.as_bytes(),
            &sealed,
        )?;
        let mut seeds =
            Self::derive_from_rev32_with_context(&identity_root, context_info.as_bytes())?;

        match Self::generate_crypto_entity(&mut seeds) {
            Ok(mut entity) => {
                entity.mnemonic = Zeroizing::new(mnemonic_input.to_string());
                entity.xid = xid;
                Ok(entity)
            }
            Err(e) => Err(e),
        }
    }

    pub fn view_wallet_unified(
        mnemonic_input: &str,
        passphrase: &str,
        secondary_passphrase: Option<&str>,
    ) -> Result<CryptoEntity, AcegfError> {
        Self::view_wallet_internal(mnemonic_input, passphrase, secondary_passphrase)
    }

    // =========================================================================
    // REV32 Seed Derivation Functions
    // =========================================================================

    // --- Ed25519 Solana ---

    pub(crate) fn derive_ed25519_solana_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut ed = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(
            identity_root,
            Self::ED25519_SOLANA_INFO_REV32,
            context,
            &mut *ed,
        )?;
        Ok(ed)
    }

    // --- Ed25519 Polkadot ---

    pub(crate) fn derive_ed25519_polkadot_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut ed = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(
            identity_root,
            Self::ED25519_POLKADOT_INFO_REV32,
            context,
            &mut *ed,
        )?;
        Ok(ed)
    }

    // --- Secp256k1 EVM ---

    pub(crate) fn derive_secp256k1_evm_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut secp_raw = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(
            identity_root,
            Self::SECP256K1_EVM_INFO_REV32,
            context,
            &mut *secp_raw,
        )?;
        Ok(Zeroizing::new(Self::normalize_secp256k1_key(&secp_raw)))
    }

    // --- Secp256k1 BTC ---

    pub(crate) fn derive_secp256k1_btc_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut secp_raw = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(
            identity_root,
            Self::SECP256K1_BTC_INFO_REV32,
            context,
            &mut *secp_raw,
        )?;
        Ok(Zeroizing::new(Self::normalize_secp256k1_key(&secp_raw)))
    }

    // --- Secp256k1 Cosmos ---

    pub(crate) fn derive_secp256k1_cosmos_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut secp_raw = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(
            identity_root,
            Self::SECP256K1_COSMOS_INFO_REV32,
            context,
            &mut *secp_raw,
        )?;
        Ok(Zeroizing::new(Self::normalize_secp256k1_key(&secp_raw)))
    }

    // --- Secp256k1 Tron ---

    pub(crate) fn derive_secp256k1_tron_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut secp_raw = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(
            identity_root,
            Self::SECP256K1_TRON_INFO_REV32,
            context,
            &mut *secp_raw,
        )?;
        Ok(Zeroizing::new(Self::normalize_secp256k1_key(&secp_raw)))
    }

    // --- X25519 ---

    pub(crate) fn derive_x25519_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut x = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(identity_root, Self::X25519_INFO_REV32, context, &mut *x)?;
        // X25519 key clamping (RFC 7748)
        x[0] &= 248;
        x[31] &= 127;
        x[31] |= 64;
        Ok(x)
    }

    // --- ML-DSA-44 (PQC) ---

    pub(crate) fn derive_ml_dsa_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut ml_dsa = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(
            identity_root,
            Self::ML_DSA_INFO_REV32,
            context,
            &mut *ml_dsa,
        )?;
        Ok(ml_dsa)
    }

    // --- SLH-DSA-SHA2-128s (FIPS 205 hash-based signature) ---

    pub(crate) fn derive_slh_dsa_sha2_128s_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut slh = Zeroizing::new([0u8; 32]);
        Self::hkdf_expand_with_context(
            identity_root,
            Self::SLH_DSA_SHA2_128S_INFO_REV32,
            context,
            &mut *slh,
        )?;
        Ok(slh)
    }

    // --- ML-KEM-768 (PQC KEM — quantum-resistant key exchange) ---
    //
    // ML-KEM-768 consumes a 64-byte seed (`d || z`, per FIPS 203 §7.1).
    // We expand 64 bytes of HKDF output in one shot using a 64-byte buffer
    // so `d` and `z` come from a single cryptographically independent
    // stream bound to the ML-KEM domain label.
    //
    // Public so that callers with a binary context (ace-te: the per-period
    // validator KEM key, context = tag("ace/te-kem/v1") ‖ genesis_hash ‖
    // chain_id ‖ period) can derive from a REV32 identity root directly;
    // pair it with `MlKem768::keypair_from_seed`. Same visibility as in the
    // standalone ACE-GF library.

    pub fn derive_ml_kem_seed_from_rev32_with_context(
        identity_root: &[u8; 32],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 64]>, AcegfError> {
        let mut out = Zeroizing::new([0u8; 64]);
        if context.is_empty() {
            Hkdf::<Sha256>::new(None, identity_root)
                .expand(Self::ML_KEM_INFO_REV32, &mut *out)
                .map_err(|_| AcegfError::KdfError)?;
        } else {
            let mut info = Self::ML_KEM_INFO_REV32.to_vec();
            info.push(b':');
            info.extend_from_slice(context);
            Hkdf::<Sha256>::new(None, identity_root)
                .expand(&info, &mut *out)
                .map_err(|_| AcegfError::KdfError)?;
        }
        Ok(out)
    }

    // =========================================================================
    // Sealed Artifact Derivation (credential-bound unseal -> 16-byte identity material)
    // =========================================================================

    fn derive_ed25519_solana_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut ed = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::ED25519_SOLANA_INFO_SEALED, &mut ed)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(ed))
    }

    fn derive_secp256k1_btc_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut secp_raw = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::SECP256K1_BTC_INFO_SEALED, &mut secp_raw)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(Self::normalize_secp256k1_key(&secp_raw)))
    }

    fn derive_ed25519_polkadot_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut ed = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::ED25519_POLKADOT_INFO_SEALED, &mut ed)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(ed))
    }

    fn derive_secp256k1_evm_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut secp_raw = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::SECP256K1_EVM_INFO_SEALED, &mut secp_raw)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(Self::normalize_secp256k1_key(&secp_raw)))
    }

    fn derive_secp256k1_cosmos_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut secp_raw = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::SECP256K1_COSMOS_INFO_SEALED, &mut secp_raw)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(Self::normalize_secp256k1_key(&secp_raw)))
    }

    fn derive_secp256k1_tron_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut secp_raw = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::SECP256K1_TRON_INFO_SEALED, &mut secp_raw)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(Self::normalize_secp256k1_key(&secp_raw)))
    }

    fn derive_x25519_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut x = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::X25519_INFO_SEALED, &mut x)
            .map_err(|_| AcegfError::KdfError)?;
        x[0] &= 248;
        x[31] &= 127;
        x[31] |= 64;
        Ok(Zeroizing::new(x))
    }

    fn derive_ml_dsa_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut ml_dsa = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::ML_DSA_INFO_SEALED, &mut ml_dsa)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(ml_dsa))
    }

    fn derive_slh_dsa_sha2_128s_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, AcegfError> {
        let mut slh = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::SLH_DSA_SHA2_128S_INFO_SEALED, &mut slh)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(slh))
    }

    fn derive_ml_kem_seed_from_material16(
        material: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 64]>, AcegfError> {
        let mut ml_kem = [0u8; 64];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::ML_KEM_INFO_SEALED, &mut ml_kem)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(Zeroizing::new(ml_kem))
    }

    pub fn clear_scheme_seeds(seeds: &mut SchemeSeeds) {
        seeds.ed25519_solana.zeroize();
        seeds.secp256k1_evm.zeroize();
        seeds.secp256k1_btc.zeroize();
        seeds.secp256k1_cosmos.zeroize();
        seeds.secp256k1_tron.zeroize();
        seeds.ed25519_polkadot.zeroize();
        seeds.x25519.zeroize();
        seeds.ml_dsa_44.zeroize();
        seeds.slh_dsa_sha2_128s.zeroize();
        seeds.ml_kem_768.zeroize();
    }

    /// Wordlist codec: 24 words → 32-byte sealed packet SA. Not BIP-39 HD,
    /// and not REV. Recover with [`Self::recover_rev32`]. Never WASM-export SA.
    pub fn decode_mnemonic_to_sealed(mnemonic_str: &str) -> Result<[u8; 32], MnemonicSealError> {
        let mnemonic = bip39::Mnemonic::parse_in(Language::English, mnemonic_str.trim())
            .map_err(|_| MnemonicSealError::InvalidFormat)?;

        let entropy = mnemonic.to_entropy();

        let sealed_bytes: [u8; 32] = entropy
            .try_into()
            .map_err(|_| MnemonicSealError::InvalidEntropy)?;

        Ok(sealed_bytes)
    }

    /// HKDF info for expanding 16-byte recovered identity material to the
    /// 32-byte Poseidon/STARK witness. Distinct from chain-key labels
    /// (`ACEGF-V1-ED25519-SOLANA`, …), so addresses stay `HKDF(material16)`.
    const REV32_EXPAND_INFO: &'static [u8] = b"ACEGF-V1-REV32";

    fn expand_material16_to_rev32(material: &[u8; 16]) -> Result<[u8; 32], AcegfError> {
        let mut rev = [0u8; 32];
        Hkdf::<Sha256>::new(None, material)
            .expand(Self::REV32_EXPAND_INFO, &mut rev)
            .map_err(|_| AcegfError::KdfError)?;
        Ok(rev)
    }

    /// Paper IAS `Recover(SA, Cred) → REV`.
    ///
    /// The 24 words encode SA. Cred unseals the 16-byte identity material
    /// (engineering compromise vs the paper's 256-bit sample). ZK-ACE wants a
    /// 32-byte `Witness.rev`, so the material is HKDF-expanded with
    /// [`Self::REV32_EXPAND_INFO`]. Rotate re-seals the same material, so this
    /// REV is invariant. Never WASM-export the returned bytes.
    pub(crate) fn recover_rev32(
        mnemonic: &str,
        passphrase: &str,
        secondary: Option<&str>,
    ) -> Result<[u8; 32], AcegfError> {
        let sealed = Self::decode_mnemonic_to_sealed(mnemonic).map_err(|_| AcegfError::InvalidFormat)?;
        let full = PassphraseSealingUtil::combine_passphrase(passphrase, secondary);
        let material =
            PassphraseSealingUtil::unseal_identity_material(&sealed, full.as_bytes())?;
        Self::expand_material16_to_rev32(&*material)
    }

    // Normalize secp256k1 key to be within valid range
    pub fn normalize_secp256k1_key(raw: &[u8; 32]) -> [u8; 32] {
        // Try to create a k256 SigningKey to validate the scalar
        match K256SigningKey::from_bytes(raw.into()) {
            Ok(_) => *raw,
            Err(_) => {
                // If invalid, hash it to get a valid scalar
                use sha2::Digest;
                let hash = sha2::Sha256::digest(raw);
                let mut out = [0u8; 32];
                out.copy_from_slice(&hash);
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins `xaddress_hash` to the exact bytes ACE Chain computes.
    ///
    /// The chain recomputes this when binding an address and rejects the
    /// binding on mismatch (`ace-engine/src/executor.rs`), and it indexes
    /// accounts by these 32 bytes. If this test fails, the wallet has silently
    /// stopped being able to register a PQC address — and nothing else would
    /// notice until a user tried it.
    ///
    /// The expected value was computed independently (not with this code) as
    /// `SHA-256(b"ace-xaddress-v1" || pk)`, transcribed from
    /// `ace-runtime/src/crypto/legacy.rs::xaddress_hash` in ACE Chain.
    /// ACE Chain is the authority: if the two ever diverge, change this crate.
    #[test]
    fn xaddress_hash_matches_ace_chain() {
        // Deterministic stand-in for a 1312-byte ML-DSA-44 public key.
        let mut pk = Vec::with_capacity(1312);
        for _ in 0..5 {
            pk.extend((0u16..256).map(|b| b as u8));
        }
        pk.extend((0u16..32).map(|b| b as u8));
        assert_eq!(pk.len(), 1312, "ML-DSA-44 public keys are 1312 bytes");

        assert_eq!(
            hex::encode(ACEGFCore::xaddress_hash(&pk)),
            "ccf6857914405ac03fe3f06ff1dfd09aeefb9e996c4d5d789705d0ac50c855a7",
        );
    }

    /// The bech32m envelope must carry those 32 bytes unchanged, so a value
    /// displayed by the wallet decodes to what the chain has indexed.
    #[test]
    fn pqc_address_round_trips_to_the_hash() {
        use bech32::FromBase32;

        let seed = Zeroizing::new([7u8; 32]);
        let addr = ACEGFCore::derive_pqc_address(&seed);
        if addr == ACEGFCore::PQC_NOT_AVAILABLE_MESSAGE {
            return; // PQC keygen unavailable in this build (WASM); nothing to check.
        }

        let (hrp, data, variant) = bech32::decode(&addr).expect("xaddress must be valid bech32");
        assert_eq!(hrp, "acegf");
        assert_eq!(variant, bech32::Variant::Bech32m);

        let bytes = Vec::<u8>::from_base32(&data).expect("payload must decode");
        assert_eq!(bytes.len(), 32, "chain indexes accounts by 32 bytes, not 20");

        let (pk, _sk) = MlDsa44::keypair_from_seed(&seed).expect("keypair");
        assert_eq!(bytes.as_slice(), ACEGFCore::xaddress_hash(&pk));
    }

    #[test]
    fn test_to_checksum_address() {
        // Test EIP-55 checksum address conversion
        let addr = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        let checksum = ACEGFCore::to_checksum_address(addr);
        assert!(checksum.starts_with("0x"));
        assert_eq!(checksum.len(), 42);

        // Verify mixed case in output
        let has_upper = checksum.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = checksum[2..].chars().any(|c| c.is_ascii_lowercase());
        assert!(has_upper || has_lower); // Checksum should have mixed case

        // Without 0x prefix should also work
        let addr_no_prefix = "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        let checksum2 = ACEGFCore::to_checksum_address(addr_no_prefix);
        assert!(checksum2.starts_with("0x"));
    }

    #[test]
    fn test_derive_x25519_public() {
        let seed = Zeroizing::new([42u8; 32]);
        let result = ACEGFCore::derive_x25519_public(&seed);
        assert!(result.is_ok());

        let pubkey_b64 = result.unwrap();
        // X25519 public key should be 32 bytes, base64 encoded (~44 chars)
        assert!(!pubkey_b64.is_empty());
        assert!(pubkey_b64.len() > 40);
    }

    #[test]
    fn test_derive_solana_address() {
        let seed = Zeroizing::new([1u8; 32]);
        let result = ACEGFCore::derive_solana_address(&seed);
        assert!(result.is_ok());

        let address = result.unwrap();
        // Solana address is base58 encoded 32-byte public key
        assert!(!address.is_empty());
        // Should be around 32-44 characters in base58
        assert!(address.len() >= 32 && address.len() <= 50);
    }

    #[test]
    fn test_derive_evm_address() {
        let seed = Zeroizing::new([1u8; 32]);
        let result = ACEGFCore::derive_evm_address(&seed);
        assert!(result.is_ok());

        let address = result.unwrap();
        // EVM address should be checksummed hex with 0x prefix
        assert!(address.starts_with("0x"));
        assert_eq!(address.len(), 42);
    }

    #[test]
    fn test_derive_cosmos_address() {
        let seed = Zeroizing::new([1u8; 32]);
        let result = ACEGFCore::derive_cosmos_address(&seed);
        assert!(result.is_ok());

        let address = result.unwrap();
        // Cosmos address should start with "cosmos1"
        assert!(address.starts_with("cosmos1"));
    }

    #[test]
    fn test_derive_polkadot_address() {
        let seed = Zeroizing::new([1u8; 32]);
        let result = ACEGFCore::derive_polkadot_address(&seed);
        assert!(result.is_ok());

        let address = result.unwrap();
        // Polkadot address is SS58 encoded, typically starts with 1
        assert!(!address.is_empty());
        assert!(address.len() > 40);
    }

    #[test]
    fn test_derive_btc_taproot_address() {
        let seed = Zeroizing::new([1u8; 32]);
        let result = ACEGFCore::derive_btc_taproot_address(&seed);
        assert!(result.is_ok());

        let address = result.unwrap();
        // Taproot address should start with "bc1p"
        assert!(address.starts_with("bc1p") || address.starts_with("bc1"));
    }

    #[test]
    fn test_derive_btc_taproot_address_testnet() {
        let seed = Zeroizing::new([1u8; 32]);

        // Mainnet
        let mainnet = ACEGFCore::derive_btc_taproot_address_for_network(&seed, false).unwrap();
        assert!(mainnet.starts_with("bc1p"));

        // Testnet
        let testnet = ACEGFCore::derive_btc_taproot_address_for_network(&seed, true).unwrap();
        assert!(testnet.starts_with("tb1p"));

        // Same key, different prefix, same witness program
        assert_ne!(mainnet, testnet);
    }

    /// The address must match the `bitcoin` crate for every key, including
    /// the half whose public key has odd y. The former WASM path skipped the
    /// even-y lift and produced unspendable addresses for those keys.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_taproot_address_matches_bitcoin_crate_for_odd_y_keys() {
        use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let mut odd_y_seen = 0;
        for i in 1u8..=32 {
            let sk: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest([i]).into());
            let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&*sk).unwrap());
            let (internal, parity) = keypair.x_only_public_key();
            if parity == bitcoin::secp256k1::Parity::Odd {
                odd_y_seen += 1;
            }
            for (testnet, network) in [
                (false, bitcoin::Network::Bitcoin),
                (true, bitcoin::Network::Testnet),
            ] {
                let expected = bitcoin::Address::p2tr(&secp, internal, None, network).to_string();
                let actual =
                    ACEGFCore::derive_btc_taproot_address_for_network(&sk, testnet).unwrap();
                assert_eq!(actual, expected);
            }
        }
        assert!(odd_y_seen > 0);
    }

    #[test]
    fn test_derive_from_rev32() {
        let identity_root = [0x11u8; 32];
        let result = ACEGFCore::derive_from_rev32_with_context(&identity_root, b"");
        assert!(result.is_ok());

        let seeds = result.unwrap();
        // All classical seeds are 32 bytes; ML-KEM-768 uses a 64-byte seed
        // (d || z per FIPS 203).
        assert_eq!(seeds.ed25519_solana.len(), 32);
        assert_eq!(seeds.secp256k1_evm.len(), 32);
        assert_eq!(seeds.secp256k1_btc.len(), 32);
        assert_eq!(seeds.secp256k1_cosmos.len(), 32);
        assert_eq!(seeds.ed25519_polkadot.len(), 32);
        assert_eq!(seeds.x25519.len(), 32);
        assert_eq!(seeds.ml_dsa_44.len(), 32);
        assert_eq!(seeds.slh_dsa_sha2_128s.len(), 32);
        assert_eq!(seeds.ml_kem_768.len(), 64);
    }

    #[test]
    fn test_derive_from_rev32_deterministic() {
        let identity_root: [u8; 32] = [0x55; 32];

        let seeds1 = ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();
        let seeds2 = ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();

        // Same root should produce same seeds
        assert_eq!(*seeds1.ed25519_solana, *seeds2.ed25519_solana);
        assert_eq!(*seeds1.secp256k1_evm, *seeds2.secp256k1_evm);
        assert_eq!(*seeds1.ml_dsa_44, *seeds2.ml_dsa_44);
        assert_eq!(*seeds1.slh_dsa_sha2_128s, *seeds2.slh_dsa_sha2_128s);
    }

    #[test]
    fn test_normalize_secp256k1_key_valid() {
        // Valid key should be unchanged
        let valid_key = [1u8; 32];
        let normalized = ACEGFCore::normalize_secp256k1_key(&valid_key);
        assert_eq!(normalized, valid_key);
    }

    #[test]
    fn test_normalize_secp256k1_key_invalid() {
        // All zeros is invalid for secp256k1
        let invalid_key = [0u8; 32];
        let normalized = ACEGFCore::normalize_secp256k1_key(&invalid_key);
        // Should be hashed to get a valid key
        assert_ne!(normalized, invalid_key);
        // The result should be a valid scalar
        assert!(K256SigningKey::from_bytes((&normalized).into()).is_ok());
    }

    #[test]
    fn test_decode_mnemonic_to_sealed_valid() {
        let result = ACEGFCore::decode_mnemonic_to_sealed(crate::test_vectors::BIP39_ZERO_ENTROPY_MNEMONIC);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), 32);
    }

    #[test]
    fn test_decode_mnemonic_to_sealed_invalid() {
        let invalid = "not a valid mnemonic phrase";
        let result = ACEGFCore::decode_mnemonic_to_sealed(invalid);
        assert!(result.is_err());
    }

    #[test]
    fn test_clear_scheme_seeds() {
        let identity_root = [0x22u8; 32];
        let mut seeds = ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();

        // Store original values
        let original_sol = *seeds.ed25519_solana;

        // Clear seeds
        ACEGFCore::clear_scheme_seeds(&mut seeds);

        // After clearing, seeds should be zeroed
        assert_eq!(*seeds.ed25519_solana, [0u8; 32]);
        assert_eq!(*seeds.secp256k1_evm, [0u8; 32]);
        assert_eq!(*seeds.ml_dsa_44, [0u8; 32]);
        assert_eq!(*seeds.slh_dsa_sha2_128s, [0u8; 32]);
        assert_ne!(original_sol, [0u8; 32]); // Original was not zero
    }

    #[test]
    fn test_pqc_not_available_message() {
        // Verify the constant is defined
        assert!(!ACEGFCore::PQC_NOT_AVAILABLE_MESSAGE.is_empty());
        assert!(ACEGFCore::PQC_NOT_AVAILABLE_MESSAGE.contains("Yallet"));
    }

    #[test]
    fn test_ml_kem_seed_is_isolated_from_ml_dsa() {
        // Even though both PQC streams are derived from the same identity_root,
        // their HKDF info labels differ so their seeds must not collide with
        // each other nor with any classical-curve seed.
        let identity_root = [0x77u8; 32];
        let seeds = ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();

        let kem_prefix = &seeds.ml_kem_768[0..32];
        assert_ne!(kem_prefix, &*seeds.ml_dsa_44);
        assert_ne!(kem_prefix, &*seeds.slh_dsa_sha2_128s);
        assert_ne!(kem_prefix, &*seeds.ed25519_solana);
        assert_ne!(kem_prefix, &*seeds.x25519);
        assert_ne!(&*seeds.slh_dsa_sha2_128s, &*seeds.ml_dsa_44);
        assert_ne!(&*seeds.slh_dsa_sha2_128s, &*seeds.ed25519_solana);

        // The second 32-byte half (z) must also differ from the first (d).
        assert_ne!(&seeds.ml_kem_768[0..32], &seeds.ml_kem_768[32..64]);
    }

    #[test]
    fn test_slh_dsa_seed_sign_verify_from_identity_root() {
        use crate::pqclean_ffi::SlhDsaSha2128s;

        let identity_root = [0x3Cu8; 32];
        let seeds = ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();
        let (pk, sk) = SlhDsaSha2128s::keypair_from_seed(&seeds.slh_dsa_sha2_128s)
            .expect("SLH keygen from derived seed");
        let msg = b"slh-from-rev32-stream";
        let sig = SlhDsaSha2128s::sign(&sk, msg).expect("sign");
        assert!(SlhDsaSha2128s::verify(&pk, msg, &sig).unwrap_or(false));
    }

    #[test]
    fn test_ml_kem_end_to_end_from_identity_root() {
        // Round-trip: derive KEM seed → keygen → encaps/decaps → same secret.
        use crate::pqclean_ffi::MlKem768;

        let identity_root = [0xC3u8; 32];
        let seeds = ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();
        let (ek, dk) = MlKem768::keypair_from_seed(&seeds.ml_kem_768).unwrap();

        let (ss_sender, ct) = MlKem768::encapsulate(&ek).unwrap();
        let ss_receiver = MlKem768::decapsulate(&dk, &ct).unwrap();
        assert_eq!(&*ss_sender, &*ss_receiver);
    }

    #[test]
    fn test_ml_kem_seed_context_isolation() {
        // Different vault contexts must yield different ML-KEM seeds
        // (i.e. the context label flows into the HKDF info for ML-KEM too).
        let identity_root = [0x42u8; 32];

        let seed_personal =
            ACEGFCore::derive_ml_kem_seed_from_rev32_with_context(&identity_root, b"").unwrap();
        let seed_vault =
            ACEGFCore::derive_ml_kem_seed_from_rev32_with_context(&identity_root, b"vault-a:0")
                .unwrap();
        assert_ne!(*seed_personal, *seed_vault);
    }

    // =========================================================================
    // Context Isolation Tests
    // =========================================================================

    #[test]
    fn test_context_produces_different_seeds() {
        let identity_root = [42u8; 32];

        let seeds_personal =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();
        let seeds_vault0 =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, b"corp-abc:OperatingFund:0")
                .unwrap();

        // Every chain must differ
        assert_ne!(*seeds_personal.ed25519_solana, *seeds_vault0.ed25519_solana);
        assert_ne!(*seeds_personal.secp256k1_evm, *seeds_vault0.secp256k1_evm);
        assert_ne!(*seeds_personal.secp256k1_btc, *seeds_vault0.secp256k1_btc);
        assert_ne!(
            *seeds_personal.secp256k1_cosmos,
            *seeds_vault0.secp256k1_cosmos
        );
        assert_ne!(
            *seeds_personal.ed25519_polkadot,
            *seeds_vault0.ed25519_polkadot
        );
        assert_ne!(*seeds_personal.x25519, *seeds_vault0.x25519);
        assert_ne!(*seeds_personal.ml_dsa_44, *seeds_vault0.ml_dsa_44);
        assert_ne!(*seeds_personal.ml_kem_768, *seeds_vault0.ml_kem_768);
    }

    #[test]
    fn test_different_contexts_produce_different_seeds() {
        let identity_root = [42u8; 32];

        let seeds_vault0 =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, b"corp-abc:OperatingFund:0")
                .unwrap();
        let seeds_vault1 =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, b"corp-abc:MnAEscrow:0")
                .unwrap();
        let seeds_vault2 =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, b"corp-xyz:OperatingFund:0")
                .unwrap();

        // All three must differ from each other
        assert_ne!(*seeds_vault0.ed25519_solana, *seeds_vault1.ed25519_solana);
        assert_ne!(*seeds_vault0.ed25519_solana, *seeds_vault2.ed25519_solana);
        assert_ne!(*seeds_vault1.ed25519_solana, *seeds_vault2.ed25519_solana);

        assert_ne!(*seeds_vault0.secp256k1_evm, *seeds_vault1.secp256k1_evm);
        assert_ne!(*seeds_vault0.secp256k1_btc, *seeds_vault1.secp256k1_btc);
    }

    #[test]
    fn test_context_is_deterministic() {
        let identity_root = [42u8; 32];
        let ctx = b"corp-abc:OperatingFund:0";

        let seeds1 = ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx).unwrap();
        let seeds2 = ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx).unwrap();

        assert_eq!(*seeds1.ed25519_solana, *seeds2.ed25519_solana);
        assert_eq!(*seeds1.secp256k1_evm, *seeds2.secp256k1_evm);
        assert_eq!(*seeds1.secp256k1_btc, *seeds2.secp256k1_btc);
        assert_eq!(*seeds1.x25519, *seeds2.x25519);
    }

    #[test]
    fn test_context_secp256k1_keys_are_valid() {
        let identity_root = [42u8; 32];
        let ctx = b"corp-abc:OperatingFund:0";

        let seeds = ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx).unwrap();

        // secp256k1 seeds must be valid scalars (normalize_secp256k1_key ensures this)
        assert!(K256SigningKey::from_bytes((&*seeds.secp256k1_evm).into()).is_ok());
        assert!(K256SigningKey::from_bytes((&*seeds.secp256k1_btc).into()).is_ok());
        assert!(K256SigningKey::from_bytes((&*seeds.secp256k1_cosmos).into()).is_ok());
    }

    #[test]
    fn test_context_x25519_key_is_clamped() {
        let identity_root = [42u8; 32];
        let ctx = b"corp-abc:OperatingFund:0";

        let seeds = ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx).unwrap();

        // X25519 clamping: low 3 bits of byte 0 cleared, high bit of byte 31 cleared, bit 6 set
        assert_eq!(seeds.x25519[0] & 0x07, 0, "low 3 bits must be 0");
        assert_eq!(seeds.x25519[31] & 0x80, 0, "high bit must be 0");
        assert_eq!(seeds.x25519[31] & 0x40, 0x40, "bit 6 must be set");
    }

    #[test]
    fn test_context_addresses_differ() {
        let identity_root = [42u8; 32];

        let mut seeds_personal =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();
        let mut seeds_vault =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, b"corp-abc:OperatingFund:0")
                .unwrap();

        let entity_personal = ACEGFCore::generate_crypto_entity(&mut seeds_personal).unwrap();
        let entity_vault = ACEGFCore::generate_crypto_entity(&mut seeds_vault).unwrap();

        // All addresses must differ
        assert_ne!(entity_personal.solana_address, entity_vault.solana_address);
        assert_ne!(entity_personal.evm_address, entity_vault.evm_address);
        assert_ne!(
            entity_personal.bitcoin_address,
            entity_vault.bitcoin_address
        );
        assert_ne!(entity_personal.cosmos_address, entity_vault.cosmos_address);
        assert_ne!(
            entity_personal.polkadot_address,
            entity_vault.polkadot_address
        );
        assert_ne!(entity_personal.x25519, entity_vault.x25519);
    }

    // --- view_wallet tests (require full wallet generation) ---

    #[test]
    fn test_view_wallet_unified_with_context_rejects_non_empty() {
        let passphrase = "test_password_ctx";
        let entity_orig = ACEGFCore::generate_ace_internal(passphrase, None).unwrap();
        let mnemonic = &entity_orig.mnemonic;

        let ok =
            ACEGFCore::view_wallet_unified_with_context(mnemonic, passphrase, None, "").unwrap();
        assert!(!ok.solana_address.is_empty());

        // Non-empty context should succeed and return context-isolated addresses
        // that differ from the default (empty-context) addresses.
        let ctx_entity = ACEGFCore::view_wallet_unified_with_context(
            mnemonic,
            passphrase,
            None,
            "corp-abc:OperatingFund:0",
        )
        .unwrap();
        assert!(!ctx_entity.solana_address.is_empty());
        assert_ne!(ok.solana_address, ctx_entity.solana_address);
        assert_ne!(ok.evm_address, ctx_entity.evm_address);
    }

    #[test]
    fn test_view_wallet_unified_roundtrip() {
        let passphrase = "test_password_unified";
        let entity_orig = ACEGFCore::generate_ace_internal(passphrase, None).unwrap();
        let mnemonic = &entity_orig.mnemonic;

        let restored = ACEGFCore::view_wallet_unified(mnemonic, passphrase, None).unwrap();
        assert_eq!(entity_orig.solana_address, restored.solana_address);
        assert_eq!(entity_orig.evm_address, restored.evm_address);
        assert_eq!(entity_orig.bitcoin_address, restored.bitcoin_address);
    }

    // =========================================================================
    // build_vault_context Tests
    // =========================================================================

    #[test]
    fn test_build_vault_context_empty() {
        let ctx = ACEGFCore::build_vault_context(&[]);
        assert_eq!(ctx, "");
    }

    #[test]
    fn test_build_vault_context_single_segment() {
        let ctx = ACEGFCore::build_vault_context(&["corp-abc"]);
        assert_eq!(ctx, "corp-abc");
    }

    #[test]
    fn test_build_vault_context_sorted_output() {
        let ctx = ACEGFCore::build_vault_context(&["OperatingFund", "corp-abc", "0"]);
        assert_eq!(ctx, "0:OperatingFund:corp-abc");
    }

    #[test]
    fn test_build_vault_context_order_independent() {
        let ctx1 = ACEGFCore::build_vault_context(&["OperatingFund", "corp-abc", "0"]);
        let ctx2 = ACEGFCore::build_vault_context(&["0", "corp-abc", "OperatingFund"]);
        let ctx3 = ACEGFCore::build_vault_context(&["corp-abc", "0", "OperatingFund"]);
        assert_eq!(ctx1, ctx2);
        assert_eq!(ctx2, ctx3);
    }

    #[test]
    fn test_build_vault_context_produces_deterministic_keys() {
        let identity_root = [42u8; 32];

        // Same segments, different order → same context → same keys
        let ctx1 = ACEGFCore::build_vault_context(&["OperatingFund", "corp-abc", "0"]);
        let ctx2 = ACEGFCore::build_vault_context(&["0", "corp-abc", "OperatingFund"]);

        let seeds1 =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx1.as_bytes()).unwrap();
        let seeds2 =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx2.as_bytes()).unwrap();

        assert_eq!(*seeds1.ed25519_solana, *seeds2.ed25519_solana);
        assert_eq!(*seeds1.secp256k1_evm, *seeds2.secp256k1_evm);
    }

    #[test]
    fn test_build_vault_context_different_segments_differ() {
        let identity_root = [42u8; 32];

        let ctx_ops = ACEGFCore::build_vault_context(&["corp-abc", "OperatingFund", "0"]);
        let ctx_escrow = ACEGFCore::build_vault_context(&["corp-abc", "MnAEscrow", "0"]);

        let seeds_ops =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx_ops.as_bytes()).unwrap();
        let seeds_escrow =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx_escrow.as_bytes())
                .unwrap();

        assert_ne!(*seeds_ops.ed25519_solana, *seeds_escrow.ed25519_solana);
        assert_ne!(*seeds_ops.secp256k1_evm, *seeds_escrow.secp256k1_evm);
    }

    #[test]
    fn test_build_vault_context_extensible_dimensions() {
        // Can freely add more dimensions without breaking anything
        let ctx_3d = ACEGFCore::build_vault_context(&["corp-abc", "OperatingFund", "0"]);
        let ctx_5d = ACEGFCore::build_vault_context(&[
            "corp-abc",
            "OperatingFund",
            "0",
            "co-signer-1",
            "2025Q1",
        ]);

        // More dimensions → different context → different keys
        assert_ne!(ctx_3d, ctx_5d);

        let identity_root = [42u8; 32];
        let seeds_3d =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx_3d.as_bytes()).unwrap();
        let seeds_5d =
            ACEGFCore::derive_from_rev32_with_context(&identity_root, ctx_5d.as_bytes()).unwrap();

        assert_ne!(*seeds_3d.ed25519_solana, *seeds_5d.ed25519_solana);
    }

    #[test]
    fn recover_rev32_is_identity_invariant_under_rotate() {
        let pass1 = "recover-pass-1";
        let pass2 = "recover-pass-2";
        let entity = ACEGFCore::generate_ace_internal(pass1, None).unwrap();
        let mnemonic1 = entity.mnemonic.to_string();
        let evm1 = entity.evm_address.clone();
        let sealed1 = ACEGFCore::decode_mnemonic_to_sealed(&mnemonic1).unwrap();
        let rev1 = ACEGFCore::recover_rev32(&mnemonic1, pass1, None).unwrap();
        assert_ne!(rev1, sealed1, "circuit REV must not be the sealed packet");
        assert!(
            ACEGFCore::recover_rev32(&mnemonic1, "wrong-pass", None).is_err(),
            "wrong Cred must fail Recover"
        );

        let mnemonic2 = ACEGFCore::change_passphrase_internal(&mnemonic1, pass1, pass2, None)
            .expect("rotate reseals the same root");
        let rev2 = ACEGFCore::recover_rev32(&mnemonic2, pass2, None).unwrap();
        assert_eq!(rev1, rev2, "Rotate must not change Recover'd REV");
        let opened = ACEGFCore::view_wallet_internal(&mnemonic2, pass2, None).unwrap();
        assert_eq!(opened.evm_address, evm1, "Rotate must not change chain addresses");
        assert_ne!(
            ACEGFCore::decode_mnemonic_to_sealed(&mnemonic2).unwrap(),
            sealed1,
            "Rotate must change SA encoding"
        );
    }

    #[test]
    fn change_passphrase_rejects_empty_new_passphrase() {
        let entity = ACEGFCore::generate_ace_internal("old-pass", None).unwrap();
        let err = ACEGFCore::change_passphrase_internal(&entity.mnemonic, "old-pass", "", None)
            .expect_err("empty new passphrase must be rejected");
        assert!(matches!(
            err.downcast_ref::<AcegfError>(),
            Some(AcegfError::EmptyPassphrase)
        ));
        let err = ACEGFCore::change_passphrase_add_admin_internal(
            &entity.mnemonic,
            "old-pass",
            "",
            "",
        )
        .expect_err("empty new passphrase and admin factor must be rejected");
        assert!(matches!(
            err.downcast_ref::<AcegfError>(),
            Some(AcegfError::EmptyPassphrase)
        ));
    }

    /// NUL joins the primary and secondary passphrase in the sealing input,
    /// so ("a\0b", None) used to seal exactly like ("a", Some("b")).
    #[test]
    fn new_passphrase_with_nul_is_rejected() {
        for (pass, secondary) in [("a\0b", None), ("a", Some("b\0c"))] {
            let err = ACEGFCore::generate_ace_internal(pass, secondary)
                .expect_err("NUL in a new passphrase must be rejected");
            assert!(matches!(err, AcegfError::PassphraseContainsNul));
        }
        let entity = ACEGFCore::generate_ace_internal("old-pass", None).unwrap();
        let err = ACEGFCore::change_passphrase_internal(&entity.mnemonic, "old-pass", "a\0b", None)
            .expect_err("NUL in a new passphrase must be rejected");
        assert!(matches!(
            err.downcast_ref::<AcegfError>(),
            Some(AcegfError::PassphraseContainsNul)
        ));
    }

    #[test]
    fn rev32_derived_slh_seed_attests_on_runtime() {
        use crate::pqclean_ffi::SlhDsaSha2128s;
        use ace_runtime::crypto::attestation::{
            auth_public_key_from_slh_dsa_sha2_128s_seed, make_credential_slh_dsa_sha2_128s,
            verify_credential,
        };
        use ace_runtime::crypto::hkdf_derive::labels;
        use ace_runtime::types::attestation::{Attestation, Domain};
        use sha2::{Digest, Sha256};

        let identity_root = [0xE5u8; 32];
        let seeds = ACEGFCore::derive_from_rev32_with_context(&identity_root, b"").unwrap();
        let stream_seed = *seeds.slh_dsa_sha2_128s;

        // Label bytes must stay aligned with ace-runtime's canonical constants.
        assert_eq!(
            labels::REV32_SLH_DSA_SHA2_128S,
            b"ACEGF-REV32-V1-SLH-DSA-SHA2-128S-PQC-IDENTITY"
        );
        assert_eq!(
            labels::SEALED_SLH_DSA_SHA2_128S,
            b"ACEGF-V1-SLH-DSA-SHA2-128S-PQC-IDENTITY"
        );

        let pk = auth_public_key_from_slh_dsa_sha2_128s_seed(&stream_seed);
        let (wallet_pk, _) = SlhDsaSha2128s::keypair_from_seed(&stream_seed).unwrap();
        assert_eq!(pk.bytes.as_slice(), wallet_pk.as_slice());

        let domain = Domain::new(1, 9);
        let idcom = {
            let h = Sha256::digest(b"parity-idcom");
            let mut out = [0u8; 32];
            out.copy_from_slice(&h);
            out
        };
        let payload = b"rev32-slh-attestation";
        let obj_hash = {
            let h = Sha256::digest(payload);
            let mut out = [0u8; 32];
            out.copy_from_slice(&h);
            out
        };
        let credential = make_credential_slh_dsa_sha2_128s(
            &stream_seed,
            &obj_hash,
            &idcom,
            &domain,
            &[0u8; 16],
        );
        let att = Attestation {
            obj_hash,
            idcom,
            domain,
            context_tag: [0u8; 16],
            credential,
        };
        assert!(verify_credential(&att, payload, &pk));
    }
}

    /// Pinned to the `kdf-dev` Argon2 profile: the canonical mnemonic is sealed
    /// with a key derived under those parameters and will not unseal under any
    /// other profile. See `test_vectors` for the full explanation.
    #[cfg(feature = "kdf-dev")]
    #[test]
    fn test_view_specific_wallet() {
        use crate::test_vectors::{BITCOIN_ADDRESS, EVM_ADDRESS, MNEMONIC, PASSPHRASE, SOLANA_ADDRESS, XID};
        match ACEGFCore::view_wallet_internal(MNEMONIC, PASSPHRASE, None) {
            Ok(entity) => {
                assert_eq!(entity.xid, XID);
                assert_eq!(entity.evm_address, EVM_ADDRESS);
                assert_eq!(entity.solana_address, SOLANA_ADDRESS);
                assert_eq!(entity.bitcoin_address, BITCOIN_ADDRESS);
            }
            Err(e) => panic!("canonical wallet must open: {:?}", e),
        }
    }

    /// Pinned to the `kdf-dev` Argon2 profile: the canonical mnemonic is sealed
    /// with a key derived under those parameters and will not unseal under any
    /// other profile. See `test_vectors` for the full explanation.
    #[cfg(feature = "kdf-dev")]
    #[test]
    fn test_xid_vs_idcom() {
        use sha3::{Digest, Sha3_256};
        use crate::test_vectors::{MNEMONIC, PASSPHRASE};

        let sealed = ACEGFCore::decode_mnemonic_to_sealed(MNEMONIC).unwrap();
        println!("sealed hex: {}", hex::encode(sealed));
        
        // Current: XID from sealed
        let xid_from_sealed = ACEGFCore::compute_xid(&sealed);
        println!("XID from sealed: {}", xid_from_sealed);

        // Alternative: XID from unsealed material
        use crate::utils::passphrase_sealing_util::PassphraseSealingUtil;
        let material = PassphraseSealingUtil::unseal_identity_material(&sealed, PASSPHRASE.as_bytes()).unwrap();
        let mut hasher = Sha3_256::new();
        hasher.update(&*material);
        hasher.update(b"acegf:xid");
        let xid_from_material = hex::encode(hasher.finalize());
        println!("XID from material: {}", xid_from_material);

        // Also: SHA3-256 of sealed without suffix
        let mut hasher2 = Sha3_256::new();
        hasher2.update(sealed);
        println!("SHA3-256(sealed): {}", hex::encode(hasher2.finalize()));

        // SHA3-256 of material without suffix  
        let mut hasher3 = Sha3_256::new();
        hasher3.update(&*material);
        println!("SHA3-256(material): {}", hex::encode(hasher3.finalize()));
    }

    #[cfg(feature = "zk")]
    #[test]
    fn test_identity_commitment() {
        use crate::test_vectors::{MNEMONIC, PASSPHRASE};
        match crate::hfi_pay::derive_binding_metadata(MNEMONIC, PASSPHRASE, 0) {
            Ok(meta) => {
                println!("identity_commitment: {}", meta.identity_commitment_hex);
                println!("claim_binding_handle: {}", meta.claim_binding_handle_hex);
            }
            Err(e) => println!("Error: {}", e),
        }
    }

    #[test]
    fn test_xid_empty_passphrase() {
        use crate::test_vectors::{MNEMONIC, PASSPHRASE, XID};
        let sealed = ACEGFCore::decode_mnemonic_to_sealed(MNEMONIC).unwrap();
        let xid = ACEGFCore::compute_xid(&sealed);
        assert_eq!(xid, XID);

        // Try view with empty passphrase to see EVM
        match ACEGFCore::view_wallet_internal(MNEMONIC, "", None) {
            Ok(e) => println!("EVM (empty pass): {}", e.evm_address),
            Err(e) => println!("Error empty pass: {:?}", e),
        }
        // Try with secondary passphrase
        match ACEGFCore::view_wallet_internal(MNEMONIC, PASSPHRASE, Some("")) {
            Ok(e) => println!("EVM (with secondary empty): {}", e.evm_address),
            Err(e) => println!("Error: {:?}", e),
        }
    }

    /// Pinned to the `kdf-dev` Argon2 profile: the canonical mnemonic is sealed
    /// with a key derived under those parameters and will not unseal under any
    /// other profile. See `test_vectors` for the full explanation.
    #[cfg(feature = "kdf-dev")]
    #[test]
    fn test_xid_variants() {
        use sha3::{Digest, Sha3_256};
        use crate::utils::passphrase_sealing_util::PassphraseSealingUtil;
        use crate::test_vectors::{MNEMONIC, PASSPHRASE};
        let sealed = ACEGFCore::decode_mnemonic_to_sealed(MNEMONIC).unwrap();
        let material = PassphraseSealingUtil::unseal_identity_material(&sealed, PASSPHRASE.as_bytes()).unwrap();

        let target = "380802043b3ff7126054883edd31dc12ca7c497da876808d87255879fa83b45c";

        for (label, input) in [
            ("SHA3(material||acegf:xid:v1)", {
                let mut h = Sha3_256::new(); h.update(&*material); h.update(b"acegf:xid:v1"); hex::encode(h.finalize())
            }),
            ("SHA3(sealed||acegf:xid:v0)", {
                let mut h = Sha3_256::new(); h.update(sealed); h.update(b"acegf:xid:v0"); hex::encode(h.finalize())
            }),
            ("SHA3(material)", {
                let mut h = Sha3_256::new(); h.update(&*material); hex::encode(h.finalize())
            }),
            ("SHA3(material||acegf:rev)", {
                let mut h = Sha3_256::new(); h.update(&*material); h.update(b"acegf:rev"); hex::encode(h.finalize())
            }),
            ("SHA3(sealed[:16]||acegf:xid)", {
                let mut h = Sha3_256::new(); h.update(&sealed[..16]); h.update(b"acegf:xid"); hex::encode(h.finalize())
            }),
        ] {
            let matches = if input == target { " <-- MATCH" } else { "" };
            println!("{}: {}{}", label, input, matches);
        }
    }

    /// Pinned to the `kdf-dev` Argon2 profile: the canonical mnemonic is sealed
    /// with a key derived under those parameters and will not unseal under any
    /// other profile. See `test_vectors` for the full explanation.
    #[cfg(feature = "kdf-dev")]
    #[test]
    fn test_xid_variants2() {
        use sha2::{Digest as _, Sha256};
        use sha3::Sha3_256;
        use crate::utils::passphrase_sealing_util::PassphraseSealingUtil;
        use crate::pqclean_ffi::MlDsa44;
        use crate::test_vectors::{MNEMONIC, PASSPHRASE};
        let sealed = ACEGFCore::decode_mnemonic_to_sealed(MNEMONIC).unwrap();
        let material = PassphraseSealingUtil::unseal_identity_material(&sealed, PASSPHRASE.as_bytes()).unwrap();
        let seeds = ACEGFCore::derive_seeds_from_sealed_passphrase(&sealed, PASSPHRASE, None).unwrap();
        let target = "380802043b3ff7126054883edd31dc12ca7c497da876808d87255879fa83b45c";

        let sha256_sealed = hex::encode(Sha256::digest(sealed));
        let sha256_material = hex::encode(Sha256::digest(&*material));
        let sha256_mldsa_seed = hex::encode(Sha256::digest(&seeds.ml_dsa_44));
        let sha3_mldsa_seed = hex::encode(Sha3_256::digest(&seeds.ml_dsa_44));
        let (mldsa_pk, _) = MlDsa44::keypair_from_seed(&seeds.ml_dsa_44).unwrap();
        let sha3_mldsa_pk = hex::encode(Sha3_256::digest(&mldsa_pk));

        for (label, val) in [
            ("SHA256(sealed)", &sha256_sealed),
            ("SHA256(material)", &sha256_material),
            ("SHA256(ml_dsa_44 seed)", &sha256_mldsa_seed),
            ("SHA3-256(ml_dsa_44 seed)", &sha3_mldsa_seed),
            ("SHA3-256(ml_dsa_44 pubkey)", &sha3_mldsa_pk),
        ] {
            let m = if val == target { " <-- MATCH" } else { "" };
            println!("{}: {}{}", label, val, m);
        }
    }

#[cfg(test)]
mod entropy_source_tests {
    use super::*;
    use std::collections::HashSet;

    // The July 2026 Coldcard losses traced back to a 2021 firmware change that
    // silently routed seed generation through a deterministic software PRNG
    // instead of the hardware RNG, leaving ~40 bits of entropy where 128 were
    // expected. The defect survived five years for two reasons that apply
    // directly to this file:
    //
    //   1. Every test asserted *determinism* (same mnemonic + passphrase must
    //      re-derive the same addresses). None asserted *freshness* (a fresh
    //      generation must not repeat), so substituting the entropy source
    //      broke nothing that was being checked.
    //
    //   2. Here the mnemonic encodes `sealed`, which is AES-256-GCM-SIV
    //      ciphertext. Diffusion makes a degenerate entropy source look
    //      uniformly random at every black-box boundary — the mnemonic, the
    //      addresses, the xid. A collapsed RNG is only observable *before*
    //      sealing.
    //
    // These tests therefore observe `new_identity_material16` directly. They
    // catch a stuck, constant, or structurally degenerate source. They cannot
    // catch a correctly-shaped CSPRNG that was merely seeded badly, which is
    // why `test_seed_path_takes_entropy_straight_from_the_os` additionally
    // pins the shape of the call itself.

    const SAMPLES: usize = 256;

    fn sample_material() -> Vec<[u8; 16]> {
        (0..SAMPLES)
            .map(|_| {
                *ACEGFCore::new_identity_material16(AccountType::Standard as u8)
                    .expect("entropy source must not fail")
            })
            .collect()
    }

    #[test]
    fn test_identity_material_never_repeats() {
        let samples = sample_material();
        let distinct: HashSet<_> = samples.iter().collect();
        assert_eq!(
            distinct.len(),
            SAMPLES,
            "identity material repeated across calls — the entropy source is \
             not producing fresh output"
        );
        assert!(
            !samples.iter().any(|s| *s == [0u8; 16]),
            "identity material came back all-zero — entropy source failed open"
        );
    }

    #[test]
    fn test_identity_material_has_no_stuck_bits() {
        let samples = sample_material();

        // Each of the 128 bit positions is observed SAMPLES times and should
        // be set about half of them. The accepted band is 25%–75%, roughly
        // eight standard deviations for Binomial(256, 0.5), so a healthy
        // source effectively never trips it while a counter, a constant, or a
        // truncated-entropy source — every bit above the counter's width sits
        // at 0 — fails immediately.
        let low = SAMPLES / 4;
        let high = SAMPLES - low;

        for bit in 0..128 {
            let ones = samples
                .iter()
                .filter(|s| s[bit / 8] >> (bit % 8) & 1 == 1)
                .count();
            assert!(
                (low..=high).contains(&ones),
                "bit {bit} was set in {ones}/{SAMPLES} samples, outside the \
                 [{low}, {high}] band — the entropy source is degenerate"
            );
        }
    }

    #[test]
    fn test_generated_wallets_are_unique_under_a_fixed_passphrase() {
        // The end-to-end counterpart: holding the passphrase constant, the only
        // thing separating two wallets is the entropy draw. Any two users who
        // pick the same passphrase must still get different funds.
        const WALLETS: usize = 16;
        let pass = "identical-passphrase-for-every-wallet";

        let mut mnemonics = HashSet::new();
        let mut addresses = HashSet::new();
        for _ in 0..WALLETS {
            let e = ACEGFCore::generate_ace_internal(pass, None).expect("generation");
            mnemonics.insert(e.mnemonic.to_string());
            addresses.insert(e.evm_address);
        }

        assert_eq!(mnemonics.len(), WALLETS, "mnemonics collided");
        assert_eq!(addresses.len(), WALLETS, "EVM addresses collided");
    }

    #[test]
    fn test_seed_path_takes_entropy_straight_from_the_os() {
        // Coldcard's regression was a one-line redirect from the hardware RNG
        // to a software PRNG. The equivalent edit here is swapping
        // `getrandom::getrandom` for anything in the `rand` family, which no
        // statistical test above would notice. Pin the call shape so that edit
        // has to fail a test before it can ship.
        let src = include_str!("acegf_core.rs");
        let start = src
            .find("fn new_identity_material16")
            .expect("seed entropy function was renamed — update this guard");
        let body = &src[start..];
        let end = body[1..]
            .find("\n    fn ")
            .map(|i| i + 1)
            .unwrap_or(body.len());
        let body = &body[..end];

        assert!(
            body.contains("getrandom::getrandom"),
            "the seed path no longer calls the OS entropy source directly"
        );
        for forbidden in ["rand::", "thread_rng", "SeedableRng", "from_seed", "ChaCha"] {
            assert!(
                !body.contains(forbidden),
                "the seed path now references `{forbidden}` — wallet seed \
                 entropy must come from the OS, never from a userspace PRNG"
            );
        }
    }

    /// Set `ACEGF_TEST_MNEMONIC` + `ACEGF_TEST_PASSPHRASE` and run with `--ignored`.
    /// Does not print REV.
    #[test]
    #[ignore]
    fn live_env_mnemonic_wallet_paths() {
        let mnemonic = std::env::var("ACEGF_TEST_MNEMONIC").expect("ACEGF_TEST_MNEMONIC");
        let pass = std::env::var("ACEGF_TEST_PASSPHRASE").expect("ACEGF_TEST_PASSPHRASE");

        let viewed = ACEGFCore::view_wallet_internal(&mnemonic, &pass, None)
            .expect("view_wallet (ACTIVE then FALLBACK unseal)");
        assert!(!viewed.xid.is_empty(), "xid");
        assert!(!viewed.solana_address.is_empty(), "solana");
        assert!(!viewed.evm_address.is_empty(), "evm");
        eprintln!(
            "view ok xid={} solana={} evm={}",
            viewed.xid, viewed.solana_address, viewed.evm_address
        );

        let unified = ACEGFCore::view_wallet_unified(&mnemonic, &pass, None).unwrap();
        assert_eq!(unified.xid, viewed.xid);
        assert_eq!(unified.evm_address, viewed.evm_address);

        let rev = ACEGFCore::recover_rev32(&mnemonic, &pass, None).expect("recover_rev32");
        assert_ne!(rev, [0u8; 32]);

        let rotated = ACEGFCore::change_passphrase_internal(&mnemonic, &pass, "tmp-rotate-pass", None)
            .expect("change_passphrase");
        let reopened = ACEGFCore::view_wallet_internal(&rotated, "tmp-rotate-pass", None).unwrap();
        assert_eq!(reopened.evm_address, viewed.evm_address);
        assert_eq!(
            ACEGFCore::recover_rev32(&rotated, "tmp-rotate-pass", None).unwrap(),
            rev
        );

        assert!(
            ACEGFCore::view_wallet_internal(&mnemonic, "wrong-passphrase", None).is_err(),
            "wrong passphrase must still fail"
        );

        let nym = crate::private_note_wallet::policy_pseudonym_from_mnemonic(&mnemonic, &pass, 0)
            .expect("policy_pseudonym");
        eprintln!("policy_pseudonym epoch0={}", hex::encode(nym));

        let session = crate::session::Session::open(&mnemonic, &pass, None).expect("Session::open");
        assert_eq!(session.wallet().evm_address, viewed.evm_address);
        let sig = session.sign_message(b"acegf-fallback-check");
        assert!(crate::session::Session::verify_message(
            &session.auth_pubkey(),
            b"acegf-fallback-check",
            &sig
        ));
        eprintln!("session sign/verify ok");

        let grant = crate::private_note_wallet::grant_for_mnemonic(&mnemonic, &pass, 8106, 2)
            .expect("private_note grant");
        assert_eq!(grant.period, 8106);
        assert_eq!(grant.owner_commitments.len(), 2);
        eprintln!("private_note grant ok owners={}", grant.owner_commitments.len());

        let ed = crate::ACEGF::sign_message_internal(&mnemonic, &pass, None, b"hello", 0)
            .expect("ed25519 sign");
        assert_eq!(ed.len(), 64);
        let evm = crate::ACEGF::sign_message_internal(&mnemonic, &pass, None, b"hello", 1)
            .expect("secp256k1 sign");
        assert!(!evm.is_empty());
        let pq = crate::ACEGF::sign_message_internal(&mnemonic, &pass, None, b"hello", 2)
            .expect("ml-dsa-44 sign");
        assert_eq!(pq.len(), 2420);
        eprintln!(
            "sign ok ed25519={} secp={} mldsa44={}",
            ed.len(),
            evm.len(),
            pq.len()
        );
    }
}
