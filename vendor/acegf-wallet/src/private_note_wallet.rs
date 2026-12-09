//! Wallet-side private-note helpers: period viewing keys, shield encoding, envelopes.
//!
//! Transfer/Unshield STARKs stay native. Shield has no proof — consensus binds the
//! opening — so the embedded wallet can deposit and then disclose one period.

use ace_private_note::{
    note_commitment, owner_commitment,
    poseidon::nullifier,
    viewing::{
        diversifier_at, disclosed_owner_commitments, nullifier_key_commitment,
        viewing_key_commitment,
    },
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;
use zk_ace::stwo::types::random_canonical_bytes32;

use crate::acegf_core::ACEGFCore;
use crate::pqclean_ffi::MlKem768;
use crate::private_note_secret::{
    nullifier_key, policy_commitment, spend_key_commitment, viewing_key,
};

pub const PRIVATE_NOTE_OPCODE: u8 = 0x60;
pub const PRIVATE_NOTE_VERSION: u8 = 1;
pub const NATIVE_ACE_ASSET: [u8; 32] = [
    0xAC, 0xE0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];
/// Private auditor grant. Carries the period viewing key (and optionally the
/// nullifier key), so it is a *decryption* capability and must only ever be
/// handed to someone the holder deliberately chose to disclose to.
pub const GRANT_PREFIX: &str = "ACEPN-VIEW:v1";
/// Public receive capability. Carries only the note-encryption public keys
/// (X25519 and ML-KEM-768) and the period's receiving addresses, so it can be
/// published in a directory: anyone can pay with it, nobody can read with it.
pub const RECEIVE_PREFIX: &str = "ACEPN-RECV:v2";
/// v1 receive grants carry no ML-KEM key. Payers refuse them so that no new
/// note is encrypted with X25519 alone.
const RECEIVE_PREFIX_V1: &str = "ACEPN-RECV:v1";
/// Must match `ace_runtime::types::private_note::PRIVATE_NOTE_FEE`.
pub const PRIVATE_NOTE_FEE: u64 = 200_000;
const HINT_DOMAIN: &[u8] = b"ace-pn-hint-v1:";
const AEAD_DOMAIN: &[u8] = b"ace-pn-aead-v1";
/// v2 note encryption: X25519 ECDH to the recipient's note-encryption key.
const NOTE_ENC_DOMAIN: &[u8] = b"ace-pn-ivk-v1";
const AEAD_DOMAIN_V2: &[u8] = b"ace-pn-aead-v2";
const HINT_DOMAIN_V2: &[u8] = b"ace-pn-hint-v2:";
/// Envelope byte 0. v1 = symmetric under the viewing key (legacy, read-only).
const ENVELOPE_V1: u8 = 1;
/// v2 = `2 || epk(32) || nonce(12) || ChaCha20Poly1305 ciphertext`.
const ENVELOPE_V2: u8 = 2;
const ENVELOPE_V2_MIN_LEN: usize = 1 + 32 + 12 + 16;
/// v3 note encryption: hybrid X25519 + ML-KEM-768 to the recipient's
/// note-encryption keys. The only envelope the wallet writes.
const NOTE_KEM_DOMAIN: &[u8] = b"ace-pn-kem-v1";
const AEAD_DOMAIN_V3: &[u8] = b"ace-pn-aead-v3";
const HINT_DOMAIN_V3: &[u8] = b"ace-pn-hint-v3:";
/// v3 = `3 || epk(32) || ML-KEM-768 ciphertext(1088) || nonce(12) || ChaCha20Poly1305 ciphertext`.
const ENVELOPE_V3: u8 = 3;
const ENVELOPE_V3_MIN_LEN: usize = 1 + 32 + MlKem768::CT_BYTES + 12 + 16;
/// Receiving addresses published in a receive grant.
const RECEIVE_DIVERSIFIERS: u64 = 8;

/// Circuit and consensus wire both fix spend arity at two outputs.
const PRIVATE_NOTE_OUTPUT_SLOTS: usize = 2;

/// Same banknote ladder consensus uses for public shield/unshield amounts.
pub fn is_private_note_denomination(amount: u64) -> bool {
    if amount == 0 {
        return false;
    }
    let mut significand = amount;
    while significand % 10 == 0 {
        significand /= 10;
    }
    matches!(significand, 1 | 2 | 5)
}

/// Paper Recover(SA, Cred) → REV32. Stays inside ace-gf — do not expose
/// this over WASM/FFI. Public outputs (policy pseudonym, viewing keys, …)
/// are derived here and only those hex values may leave the crate.
pub(crate) fn recover_rev(
    mnemonic: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    ACEGFCore::recover_rev32(mnemonic, passphrase, None)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

/// Poseidon policy pseudonym. REV is recovered and discarded here.
pub fn policy_pseudonym_from_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    epoch: u64,
) -> Result<[u8; 32], String> {
    let rev = recover_rev(mnemonic, passphrase)?;
    Ok(policy_commitment(&rev, epoch))
}

pub fn recipient_hint(viewing_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HINT_DOMAIN);
    hasher.update(viewing_key);
    hasher.finalize().into()
}

fn aead_key(viewing_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AEAD_DOMAIN);
    hasher.update(viewing_key);
    hasher.finalize().into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteOpening {
    pub v: u8,
    pub amount: u64,
    pub asset_id: String,
    pub owner_commitment: String,
    pub rho: String,
    pub rseed: String,
    pub period: u64,
    pub diversifier_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeriodGrant {
    pub period: u64,
    pub viewing_key: String,
    pub nullifier_key: String,
    pub viewing_key_commitment: String,
    /// Legacy v1 scan tag (`H(viewing_key)`). Still needed to find notes
    /// written before v2 envelopes; nothing writes it any more.
    pub recipient_hint: String,
    pub owner_commitments: Vec<String>,
    /// **Secret.** Decrypts every note of the period. Never publish this.
    pub grant: String,
    /// Public note-encryption key — the half a payer needs.
    pub note_enc_pubkey: String,
    /// Public ML-KEM-768 note-encryption key, hex. A payer needs it too.
    pub note_kem_pubkey: String,
    /// **Publishable.** Hand this to a directory, never `grant`.
    pub receive_grant: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldPlan {
    pub payload_hex: String,
    pub commitment: String,
    pub owner_commitment: String,
    pub recipient_hint: String,
    pub amount: u64,
    pub period: u64,
    pub diversifier_index: u64,
    pub rho: String,
    pub rseed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpentOpeningWire {
    pub period: u64,
    pub diversifier: String,
    pub asset_id: String,
    pub amount: String,
    pub rho: String,
    pub rseed: String,
    pub commitment: String,
    pub position: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedOpeningWire {
    pub asset_id: String,
    pub amount: String,
    pub owner_commitment: String,
    pub rho: String,
    pub rseed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedOutputWire {
    pub commitment: String,
    pub recipient_hint: String,
    pub envelope_version: u8,
    pub envelope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferPlan {
    pub spent: Vec<SpentOpeningWire>,
    pub created: Vec<CreatedOpeningWire>,
    pub encrypted_outputs: Vec<EncryptedOutputWire>,
    pub send_amount: u64,
    pub change_amount: u64,
    pub fee: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnshieldPlan {
    pub spent: Vec<SpentOpeningWire>,
    pub created: Vec<CreatedOpeningWire>,
    pub encrypted_outputs: Vec<EncryptedOutputWire>,
    pub public_amount: u64,
    pub change_amount: u64,
    pub fee: u64,
    pub to_idcom: String,
}

#[derive(Deserialize)]
struct SpentNoteDraft {
    amount: serde_json::Value,
    period: u64,
    diversifier_index: u64,
    rho: String,
    rseed: String,
    #[serde(default)]
    position: u64,
}

#[derive(Serialize, Deserialize)]
struct WireEncryptedNote {
    recipient_hint: [u8; 32],
    envelope_version: u8,
    envelope: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WirePrivateOutput {
    commitment: [u8; 32],
    encrypted_notes: Vec<WireEncryptedNote>,
}

#[derive(Serialize, Deserialize)]
struct WireShield {
    from_idcom: [u8; 32],
    asset_id: [u8; 32],
    public_amount: u64,
    output: WirePrivateOutput,
    owner_commitment: [u8; 32],
    rho: [u8; 32],
    rseed: [u8; 32],
}

/// Runtime `PrivateNoteOp` lists Shield first, so this single-variant enum
/// serializes as the same bincode discriminant.
#[derive(Serialize, Deserialize)]
enum WirePrivateNoteOp {
    Shield(WireShield),
}

fn parse_hex32(hex: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex.trim().trim_start_matches("0x");
    let bytes = hex::decode(raw).map_err(|e| format!("{label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 32 bytes"))
}

fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn nullifier_hex(
    nullifier_key_hex: &str,
    commitment_hex: &str,
    position: u64,
) -> Result<String, String> {
    let nk = parse_hex32(nullifier_key_hex, "nullifier key")?;
    let commitment = parse_hex32(commitment_hex, "commitment")?;
    Ok(to_hex(&nullifier(
        nullifier_key_commitment(&nk),
        commitment,
        position,
    )))
}

pub fn format_grant(period: u64, viewing_key: &[u8; 32], nullifier_key: &[u8; 32]) -> String {
    format!(
        "{GRANT_PREFIX}:{period}:{}:{}",
        to_hex(viewing_key),
        to_hex(nullifier_key)
    )
}

/// The publishable half of a period: where to pay and how to encrypt to it.
///
/// Deliberately contains no viewing key. This is what goes in the email
/// directory; [`PeriodGrant::grant`] never should.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiveGrant {
    pub period: u64,
    pub note_enc_pubkey: String,
    pub note_kem_pubkey: String,
    pub owner_commitments: Vec<String>,
    pub receive_grant: String,
    /// Compact Bech32m payment address for diversifier index 0 (testnet HRP by default).
    #[serde(default)]
    pub payment_address: String,
    /// One compact payment address per published owner commitment.
    #[serde(default)]
    pub payment_addresses: Vec<String>,
}

pub fn format_receive_grant(
    period: u64,
    keys: &NoteEncKeys,
    owner_commitments: &[[u8; 32]],
) -> String {
    let mut out = format!(
        "{RECEIVE_PREFIX}:{period}:{}:{}",
        to_hex(&keys.x25519),
        to_hex(&keys.ml_kem[..])
    );
    for owner in owner_commitments {
        out.push(':');
        out.push_str(&to_hex(owner));
    }
    out
}

/// Parsed public receive capability (ACEPN-RECV or compact payment address).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReceiveGrant {
    pub period: u64,
    pub keys: NoteEncKeys,
    pub owners: Vec<[u8; 32]>,
    /// When set (compact `acepn*` address), the opening must use this
    /// diversifier index even though `owners` has a single element at list
    /// position 0. ACEPN-RECV leaves this `None` and uses the list index.
    pub forced_diversifier_index: Option<u64>,
}

/// Parse a public receive capability. Rejects an `ACEPN-VIEW` grant outright:
/// a viewing grant is a decryption key, and accepting one here is what let a
/// payment directory hand every payer the recipient's whole period.
///
/// Also accepts a compact `acepn1…` / `acepnt1…` / `acepnd1…` payment address.
pub fn parse_receive_grant(grant: &str) -> Result<ParsedReceiveGrant, String> {
    let trimmed = grant.trim();
    if trimmed.starts_with(GRANT_PREFIX) {
        return Err(
            "that is a viewing grant (ACEPN-VIEW), which can decrypt notes. Publish and pay to \
             an ACEPN-RECV receive grant instead"
                .into(),
        );
    }
    if crate::private_note_payment_address::looks_like_payment_address(trimmed) {
        let decoded = crate::private_note_payment_address::decode_payment_address(trimmed)
            .map_err(|e| e.to_string())?;
        return Ok(ParsedReceiveGrant {
            period: decoded.period,
            keys: decoded.keys,
            owners: vec![decoded.owner_commitment],
            forced_diversifier_index: Some(decoded.diversifier_index),
        });
    }
    if trimmed.starts_with(&format!("{RECEIVE_PREFIX_V1}:")) {
        return Err(
            "that receive grant (ACEPN-RECV:v1) has no post-quantum key. Ask the recipient for \
             a current receive grant or payment address"
                .into(),
        );
    }
    let rest = trimmed
        .strip_prefix(&format!("{RECEIVE_PREFIX}:"))
        .ok_or_else(|| "not an ACE private-note receive grant".to_string())?;
    let mut parts = rest.split(':');
    let period: u64 = parts
        .next()
        .ok_or("missing period")?
        .parse()
        .map_err(|_| "invalid period")?;
    let pk_d = parse_hex32(
        parts.next().ok_or("missing note-encryption key")?,
        "note-encryption key",
    )?;
    let ml_kem = parse_note_kem_pubkey(parts.next().ok_or("missing ML-KEM note-encryption key")?)?;
    let owners = parts
        .filter(|part| !part.is_empty())
        .map(|part| parse_hex32(part, "owner commitment"))
        .collect::<Result<Vec<_>, _>>()?;
    if owners.is_empty() {
        return Err("receive grant has no receiving address".into());
    }
    Ok(ParsedReceiveGrant {
        period,
        keys: NoteEncKeys { x25519: pk_d, ml_kem },
        owners,
        forced_diversifier_index: None,
    })
}

/// Build the publishable receive capability for a period.
pub fn receive_grant_for_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    period: u64,
) -> Result<ReceiveGrant, String> {
    let rev = recover_rev(mnemonic, passphrase)?;
    let vk = viewing_key(&rev, period);
    Ok(receive_grant_from_viewing_key(&vk, period))
}

fn receive_grant_from_viewing_key(viewing_key: &[u8; 32], period: u64) -> ReceiveGrant {
    use crate::private_note_payment_address::{encode_payment_address, PaymentNetwork};

    let keys = note_enc_keys(viewing_key);
    let owners = disclosed_owner_commitments(viewing_key, RECEIVE_DIVERSIFIERS);
    // The wallet does not know its network, so this encodes with the testnet
    // HRP; the Portal re-encodes from parts for the chain it is on.
    let payment_addresses: Vec<String> = owners
        .iter()
        .enumerate()
        .map(|(index, owner)| {
            encode_payment_address(period, &keys, owner, index as u64, PaymentNetwork::Testnet)
        })
        .collect();
    let payment_address = payment_addresses.first().cloned().unwrap_or_default();
    ReceiveGrant {
        period,
        note_enc_pubkey: to_hex(&keys.x25519),
        note_kem_pubkey: to_hex(&keys.ml_kem[..]),
        owner_commitments: owners.iter().map(|c| to_hex(c)).collect(),
        receive_grant: format_receive_grant(period, &keys, &owners),
        payment_address,
        payment_addresses,
    }
}

pub fn parse_grant(grant: &str) -> Result<(u64, [u8; 32], Option<[u8; 32]>), String> {
    let trimmed = grant.trim();
    let rest = trimmed
        .strip_prefix(&format!("{GRANT_PREFIX}:"))
        .ok_or_else(|| "not an ACE period viewing grant".to_string())?;
    let mut parts = rest.split(':');
    let period: u64 = parts
        .next()
        .ok_or("missing period")?
        .parse()
        .map_err(|_| "invalid period")?;
    let vk = parse_hex32(parts.next().ok_or("missing viewing key")?, "viewing key")?;
    let nk = match parts.next() {
        Some(hex) if !hex.is_empty() => Some(parse_hex32(hex, "nullifier key")?),
        _ => None,
    };
    Ok((period, vk, nk))
}

pub fn grant_for_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    period: u64,
    diversifier_count: u32,
) -> Result<PeriodGrant, String> {
    let rev = recover_rev(mnemonic, passphrase)?;
    grant_for_rev(&rev, period, diversifier_count)
}

fn grant_for_rev(
    rev: &[u8; 32],
    period: u64,
    diversifier_count: u32,
) -> Result<PeriodGrant, String> {
    let count = diversifier_count.clamp(1, 32);
    let vk = viewing_key(rev, period);
    let nk = nullifier_key(rev, period);
    let owners = disclosed_owner_commitments(&vk, u64::from(count));
    Ok(PeriodGrant {
        period,
        viewing_key: to_hex(&vk),
        nullifier_key: to_hex(&nk),
        viewing_key_commitment: to_hex(&viewing_key_commitment(&vk)),
        recipient_hint: to_hex(&recipient_hint(&vk)),
        owner_commitments: owners.iter().map(|c| to_hex(c)).collect(),
        grant: format_grant(period, &vk, &nk),
        note_enc_pubkey: to_hex(&note_enc_public(&vk)),
        note_kem_pubkey: to_hex(&note_kem_keypair(&vk).0),
        receive_grant: receive_grant_from_viewing_key(&vk, period).receive_grant,
    })
}

pub fn grant_from_viewing_key(
    viewing_key_hex: &str,
    period: u64,
    diversifier_count: u32,
) -> Result<PeriodGrant, String> {
    let vk = parse_hex32(viewing_key_hex, "viewing key")?;
    let count = diversifier_count.clamp(1, 32);
    let owners = disclosed_owner_commitments(&vk, u64::from(count));
    Ok(PeriodGrant {
        period,
        viewing_key: to_hex(&vk),
        nullifier_key: String::new(),
        viewing_key_commitment: to_hex(&viewing_key_commitment(&vk)),
        recipient_hint: to_hex(&recipient_hint(&vk)),
        owner_commitments: owners.iter().map(|c| to_hex(c)).collect(),
        grant: format!(
            "{GRANT_PREFIX}:{period}:{}",
            to_hex(&vk)
        ),
        note_enc_pubkey: to_hex(&note_enc_public(&vk)),
        note_kem_pubkey: to_hex(&note_kem_keypair(&vk).0),
        receive_grant: receive_grant_from_viewing_key(&vk, period).receive_grant,
    })
}

/// The recipient's note-encryption secret for a period, derived from the
/// period viewing key.
///
/// This is what makes a receive grant publishable: the payer needs the public
/// half to encrypt, and only the holder of the viewing key can derive the
/// secret half. v1 encrypted directly under the viewing key, which meant every
/// payer had to be handed a key that decrypts every *other* note in the period.
fn note_enc_secret(viewing_key: &[u8; 32]) -> X25519Secret {
    let mut hasher = Sha256::new();
    hasher.update(NOTE_ENC_DOMAIN);
    hasher.update(viewing_key);
    let bytes: [u8; 32] = hasher.finalize().into();
    // x25519-dalek clamps on use, so any 32 bytes are a valid scalar.
    X25519Secret::from(bytes)
}

/// Public half of [`note_enc_secret`]. Safe to publish.
pub fn note_enc_public(viewing_key: &[u8; 32]) -> [u8; 32] {
    X25519Public::from(&note_enc_secret(viewing_key)).to_bytes()
}

/// The recipient's ML-KEM-768 note-encryption key pair for a period, derived
/// from the period viewing key the same way as [`note_enc_secret`]: the
/// encapsulation key is publishable, the decapsulation key needs the viewing key.
fn note_kem_keypair(
    viewing_key: &[u8; 32],
) -> ([u8; MlKem768::EK_BYTES], Zeroizing<[u8; MlKem768::DK_BYTES]>) {
    let mut hasher = Sha512::new();
    hasher.update(NOTE_KEM_DOMAIN);
    hasher.update(viewing_key);
    let seed: Zeroizing<[u8; MlKem768::SEED_BYTES]> = Zeroizing::new(hasher.finalize().into());
    MlKem768::keypair_from_seed(&seed).expect("ML-KEM-768 key generation from a 64-byte seed")
}

/// A recipient's published note-encryption keys. v3 envelopes need both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteEncKeys {
    pub x25519: [u8; 32],
    pub ml_kem: Box<[u8; MlKem768::EK_BYTES]>,
}

/// Both public note-encryption keys of a period. Safe to publish.
pub fn note_enc_keys(viewing_key: &[u8; 32]) -> NoteEncKeys {
    NoteEncKeys {
        x25519: note_enc_public(viewing_key),
        ml_kem: Box::new(note_kem_keypair(viewing_key).0),
    }
}

/// Parse a published ML-KEM-768 note-encryption key and apply the FIPS 203
/// encapsulation-key input check, so a malformed key fails when the grant is
/// read rather than when a payment is built.
pub(crate) fn parse_note_kem_pubkey(hex_key: &str) -> Result<Box<[u8; MlKem768::EK_BYTES]>, String> {
    let bytes = hex::decode(hex_key.trim().trim_start_matches("0x"))
        .map_err(|e| format!("ML-KEM note-encryption key: {e}"))?;
    let key: [u8; MlKem768::EK_BYTES] = bytes.as_slice().try_into().map_err(|_| {
        format!("ML-KEM note-encryption key must be {} bytes", MlKem768::EK_BYTES)
    })?;
    check_note_kem_pubkey(&key)?;
    Ok(Box::new(key))
}

/// FIPS 203 input check on an ML-KEM-768 encapsulation key.
pub(crate) fn check_note_kem_pubkey(key: &[u8; MlKem768::EK_BYTES]) -> Result<(), String> {
    use fips203::traits::SerDes;
    fips203::ml_kem_768::EncapsKey::try_from_bytes(*key)
        .map(|_| ())
        .map_err(|e| format!("invalid ML-KEM note-encryption key: {e}"))
}

/// AEAD key and per-note detection tag for one v2 envelope.
///
/// Both are derived from the ECDH shared secret, so the tag differs for every
/// note even to the same recipient. The v1 tag was `H(viewing_key)`, a constant
/// per (recipient, period) that publicly grouped a recipient's notes on-chain.
fn v2_note_keys(shared: &[u8; 32], epk: &[u8; 32], pk_d: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut aead = Sha256::new();
    aead.update(AEAD_DOMAIN_V2);
    aead.update(shared);
    aead.update(epk);
    aead.update(pk_d);
    let mut tag = Sha256::new();
    tag.update(HINT_DOMAIN_V2);
    tag.update(shared);
    tag.update(epk);
    (aead.finalize().into(), tag.finalize().into())
}

/// Reject a contributory-behaviour failure: a low-order peer key drives the
/// shared secret to zero, which would make the "encryption" a fixed key.
fn check_shared(shared: [u8; 32]) -> Result<[u8; 32], String> {
    if shared == [0u8; 32] {
        return Err("invalid note-encryption public key (degenerate shared secret)".into());
    }
    Ok(shared)
}

/// Legacy v2 envelope writer (X25519 only). Retained only so tests can prove
/// v2 notes stay readable; the wallet writes v3.
#[cfg(test)]
fn encrypt_opening_v2(
    pk_d: &[u8; 32],
    opening: &NoteOpening,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let esk = X25519Secret::from(random_32());
    let epk = X25519Public::from(&esk).to_bytes();
    let shared = check_shared(esk.diffie_hellman(&X25519Public::from(*pk_d)).to_bytes())?;
    let (key, hint) = v2_note_keys(&shared, &epk, pk_d);

    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = serde_json::to_vec(opening).map_err(|e| e.to_string())?;
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|e| e.to_string())?;

    let mut out = Vec::with_capacity(1 + 32 + 12 + ciphertext.len());
    out.push(ENVELOPE_V2);
    out.extend_from_slice(&epk);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok((out, hint))
}

fn decrypt_opening_v2(viewing_key: &[u8; 32], envelope: &[u8]) -> Result<NoteOpening, String> {
    if envelope.len() < ENVELOPE_V2_MIN_LEN {
        return Err("truncated private-note envelope".into());
    }
    let mut epk = [0u8; 32];
    epk.copy_from_slice(&envelope[1..33]);
    let ivk = note_enc_secret(viewing_key);
    let pk_d = X25519Public::from(&ivk).to_bytes();
    let shared = check_shared(ivk.diffie_hellman(&X25519Public::from(epk)).to_bytes())?;
    let (key, _) = v2_note_keys(&shared, &epk, &pk_d);

    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
    let nonce = Nonce::from_slice(&envelope[33..45]);
    let plaintext = cipher
        .decrypt(nonce, envelope[45..].as_ref())
        .map_err(|_| "could not open this note with that viewing key".to_string())?;
    serde_json::from_slice(&plaintext).map_err(|e| e.to_string())
}

/// AEAD key and per-note detection tag for one v3 envelope.
///
/// Both shared secrets feed both outputs, so recovering either key needs the
/// X25519 and the ML-KEM secret. The ML-KEM ciphertext is bound into the AEAD
/// key so a ciphertext from one envelope cannot be spliced into another.
fn v3_note_keys(
    ss_x: &[u8; 32],
    ss_k: &[u8; 32],
    epk: &[u8; 32],
    kem_ct: &[u8],
    pk_d: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut aead = Sha256::new();
    aead.update(AEAD_DOMAIN_V3);
    aead.update(ss_x);
    aead.update(ss_k);
    aead.update(epk);
    aead.update(kem_ct);
    aead.update(pk_d);
    let mut tag = Sha256::new();
    tag.update(HINT_DOMAIN_V3);
    tag.update(ss_x);
    tag.update(ss_k);
    tag.update(epk);
    (Zeroizing::new(aead.finalize().into()), tag.finalize().into())
}

/// Encrypt a note opening to a recipient's published note-encryption keys.
/// Returns the envelope and the per-note detection tag to publish with it.
fn encrypt_opening_v3(
    keys: &NoteEncKeys,
    opening: &NoteOpening,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let esk = X25519Secret::from(random_32());
    let epk = X25519Public::from(&esk).to_bytes();
    let ss_x = check_shared(esk.diffie_hellman(&X25519Public::from(keys.x25519)).to_bytes())?;
    let (ss_k, kem_ct) = MlKem768::encapsulate(&keys.ml_kem)?;
    let (key, hint) = v3_note_keys(&ss_x, &ss_k, &epk, &kem_ct, &keys.x25519);

    let cipher = ChaCha20Poly1305::new_from_slice(&key[..]).map_err(|e| e.to_string())?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = serde_json::to_vec(opening).map_err(|e| e.to_string())?;
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|e| e.to_string())?;

    let mut out = Vec::with_capacity(ENVELOPE_V3_MIN_LEN - 16 + ciphertext.len());
    out.push(ENVELOPE_V3);
    out.extend_from_slice(&epk);
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok((out, hint))
}

/// AEAD key and detection tag of a v3 envelope for this viewing key.
fn v3_envelope_keys(
    viewing_key: &[u8; 32],
    envelope: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), String> {
    if envelope.len() < ENVELOPE_V3_MIN_LEN {
        return Err("truncated private-note envelope".into());
    }
    let mut epk = [0u8; 32];
    epk.copy_from_slice(&envelope[1..33]);
    let mut kem_ct = [0u8; MlKem768::CT_BYTES];
    kem_ct.copy_from_slice(&envelope[33..33 + MlKem768::CT_BYTES]);
    let ivk = note_enc_secret(viewing_key);
    let pk_d = X25519Public::from(&ivk).to_bytes();
    let ss_x = check_shared(ivk.diffie_hellman(&X25519Public::from(epk)).to_bytes())?;
    let (_, dk) = note_kem_keypair(viewing_key);
    let ss_k = MlKem768::decapsulate(&dk, &kem_ct)?;
    Ok(v3_note_keys(&ss_x, &ss_k, &epk, &kem_ct, &pk_d))
}

fn decrypt_opening_v3(viewing_key: &[u8; 32], envelope: &[u8]) -> Result<NoteOpening, String> {
    let (key, _) = v3_envelope_keys(viewing_key, envelope)?;
    let body = &envelope[33 + MlKem768::CT_BYTES..];
    let cipher = ChaCha20Poly1305::new_from_slice(&key[..]).map_err(|e| e.to_string())?;
    let nonce = Nonce::from_slice(&body[..12]);
    let plaintext = cipher
        .decrypt(nonce, body[12..].as_ref())
        .map_err(|_| "could not open this note with that viewing key".to_string())?;
    serde_json::from_slice(&plaintext).map_err(|e| e.to_string())
}

/// Recompute the detection tag a v2 or v3 envelope should carry, for a scanner
/// that wants to skip the AEAD when a note is not theirs.
pub fn envelope_hint(viewing_key: &[u8; 32], envelope: &[u8]) -> Option<[u8; 32]> {
    match envelope.first() {
        Some(&ENVELOPE_V2) if envelope.len() >= ENVELOPE_V2_MIN_LEN => {
            let mut epk = [0u8; 32];
            epk.copy_from_slice(&envelope[1..33]);
            let ivk = note_enc_secret(viewing_key);
            let pk_d = X25519Public::from(&ivk).to_bytes();
            let shared =
                check_shared(ivk.diffie_hellman(&X25519Public::from(epk)).to_bytes()).ok()?;
            Some(v2_note_keys(&shared, &epk, &pk_d).1)
        }
        Some(&ENVELOPE_V3) => v3_envelope_keys(viewing_key, envelope).ok().map(|(_, tag)| tag),
        _ => None,
    }
}

/// Legacy v1 envelope writer. Retained only so tests can prove v1 notes stay
/// readable; nothing in the wallet writes v1 any more.
#[cfg(test)]
fn encrypt_opening(viewing_key: &[u8; 32], opening: &NoteOpening) -> Result<Vec<u8>, String> {
    let key = aead_key(viewing_key);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = serde_json::to_vec(opening).map_err(|e| e.to_string())?;
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(1 + 12 + ciphertext.len());
    out.push(1);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_opening(viewing_key_hex: &str, envelope_hex: &str) -> Result<NoteOpening, String> {
    let vk = parse_hex32(viewing_key_hex, "viewing key")?;
    let envelope = hex::decode(envelope_hex.trim().trim_start_matches("0x"))
        .map_err(|e| format!("envelope: {e}"))?;
    match envelope.first() {
        // v1 notes stay readable so an existing pool is not stranded, but
        // nothing writes them any more.
        Some(&ENVELOPE_V1) => {}
        Some(&ENVELOPE_V2) => return decrypt_opening_v2(&vk, &envelope),
        Some(&ENVELOPE_V3) => return decrypt_opening_v3(&vk, &envelope),
        _ => return Err("unsupported private-note envelope".into()),
    }
    if envelope.len() < 14 {
        return Err("truncated private-note envelope".into());
    }
    let nonce = Nonce::from_slice(&envelope[1..13]);
    let key = aead_key(&vk);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
    let plaintext = cipher
        .decrypt(nonce, envelope[13..].as_ref())
        .map_err(|_| "could not open this note with that viewing key".to_string())?;
    serde_json::from_slice(&plaintext).map_err(|e| e.to_string())
}

pub fn encode_shield(
    mnemonic: &str,
    passphrase: &str,
    from_idcom_hex: &str,
    amount: u64,
    period: u64,
    diversifier_index: u64,
) -> Result<ShieldPlan, String> {
    if !is_private_note_denomination(amount) {
        return Err(format!(
            "amount {amount} is not a permitted denomination (1, 2, or 5 × 10^k raw units)"
        ));
    }
    let rev = recover_rev(mnemonic, passphrase)?;
    let from_idcom = parse_hex32(from_idcom_hex, "id_com")?;
    let vk = viewing_key(&rev, period);
    let owner = owner_commitment(
        &viewing_key_commitment(&vk),
        &diversifier_at(&vk, diversifier_index),
    );
    // Every note output draws its opening under one encoding rule.
    let (rho, rseed) = (random_canonical_bytes32(), random_canonical_bytes32());
    let commitment = note_commitment(NATIVE_ACE_ASSET, amount, owner, rho, rseed);
    let opening = NoteOpening {
        v: PRIVATE_NOTE_VERSION,
        amount,
        asset_id: to_hex(&NATIVE_ACE_ASSET),
        owner_commitment: to_hex(&owner),
        rho: to_hex(&rho),
        rseed: to_hex(&rseed),
        period,
        diversifier_index,
    };
    // A shield is a payment to yourself; encrypt it the same way so its tag is
    // per-note rather than a constant that groups all your shields on-chain.
    let (envelope, hint) = encrypt_opening_v3(&note_enc_keys(&vk), &opening)?;
    let op = WirePrivateNoteOp::Shield(WireShield {
        from_idcom,
        asset_id: NATIVE_ACE_ASSET,
        public_amount: amount,
        output: WirePrivateOutput {
            commitment,
            encrypted_notes: vec![WireEncryptedNote {
                recipient_hint: hint,
                envelope_version: PRIVATE_NOTE_VERSION,
                envelope,
            }],
        },
        owner_commitment: owner,
        rho,
        rseed,
    });
    let body = bincode::serialize(&op).map_err(|e| e.to_string())?;
    let mut payload = Vec::with_capacity(1 + body.len());
    payload.push(PRIVATE_NOTE_OPCODE);
    payload.extend_from_slice(&body);
    Ok(ShieldPlan {
        payload_hex: to_hex(&payload),
        commitment: to_hex(&commitment),
        owner_commitment: to_hex(&owner),
        recipient_hint: to_hex(&hint),
        amount,
        period,
        diversifier_index,
        rho: to_hex(&rho),
        rseed: to_hex(&rseed),
    })
}

fn json_u64(value: &serde_json::Value, label: &str) -> Result<u64, String> {
    match value {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| format!("{label} is not a u64")),
        serde_json::Value::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|e| format!("{label}: {e}")),
        _ => Err(format!("{label} must be a decimal string")),
    }
}

fn random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

fn created_output(
    asset_id: [u8; 32],
    amount: u64,
    owner: [u8; 32],
    keys: &NoteEncKeys,
    period: u64,
    diversifier_index: u64,
) -> Result<(CreatedOpeningWire, EncryptedOutputWire), String> {
    // The recipient, change and padding notes use the Shield's encoding rule.
    let rho = random_canonical_bytes32();
    let rseed = random_canonical_bytes32();
    let commitment = note_commitment(asset_id, amount, owner, rho, rseed);
    let opening = NoteOpening {
        v: PRIVATE_NOTE_VERSION,
        amount,
        asset_id: to_hex(&asset_id),
        owner_commitment: to_hex(&owner),
        rho: to_hex(&rho),
        rseed: to_hex(&rseed),
        period,
        diversifier_index,
    };
    let (envelope, hint) = encrypt_opening_v3(keys, &opening)?;
    Ok((
        CreatedOpeningWire {
            asset_id: to_hex(&asset_id),
            amount: amount.to_string(),
            owner_commitment: to_hex(&owner),
            rho: to_hex(&rho),
            rseed: to_hex(&rseed),
        },
        EncryptedOutputWire {
            commitment: to_hex(&commitment),
            recipient_hint: to_hex(&hint),
            // Consensus wire version, unchanged. The crypto version is the
            // first byte of `envelope`.
            envelope_version: PRIVATE_NOTE_VERSION,
            envelope: to_hex(&envelope),
        },
    ))
}

/// A spend always publishes two output envelopes. When change is absent — a
/// full unshield, or a transfer that spends a note down to the fee — the
/// unused slot is a zero-value note. Its key is discarded, so the scanner
/// will not adopt it and it adds nothing to the balance. The prover then
/// commits to this opening instead of inventing a second commitment the
/// envelope list does not carry.
fn pad_output_slots(
    asset_id: [u8; 32],
    created: &mut Vec<CreatedOpeningWire>,
    encrypted_outputs: &mut Vec<EncryptedOutputWire>,
) -> Result<(), String> {
    while encrypted_outputs.len() < PRIVATE_NOTE_OUTPUT_SLOTS {
        // A raw 32-byte owner is not a canonical M31 digest: about half of the
        // limbs sit at or above the field modulus, and the prover then rejects
        // the opening. Derive the owner the same way a real note does, from a
        // throwaway viewing key that is not the sender's.
        let vk = viewing_key(&random_32(), 0);
        let owner = owner_commitment(&viewing_key_commitment(&vk), &diversifier_at(&vk, 0));
        let keys = note_enc_keys(&vk);
        let (note, env) = created_output(asset_id, 0, owner, &keys, 0, 0)?;
        created.push(note);
        encrypted_outputs.push(env);
    }
    Ok(())
}

/// Plan a 1-in Transfer: one real spend, recipient output, optional change.
/// Merkle siblings stay empty — the node fills them at prove time.
pub fn plan_transfer(
    mnemonic: &str,
    passphrase: &str,
    spent_notes_json: &str,
    recipient_grant: &str,
    send_amount: u64,
) -> Result<TransferPlan, String> {
    if send_amount == 0 {
        return Err("send amount must be greater than zero".into());
    }
    if !is_private_note_denomination(send_amount) {
        return Err(format!(
            "amount {send_amount} is not a permitted denomination (1, 2, or 5 × 10^k raw units)"
        ));
    }
    let rev = recover_rev(mnemonic, passphrase)?;
    let drafts: Vec<SpentNoteDraft> = serde_json::from_str(spent_notes_json)
        .map_err(|e| format!("spent notes: {e}"))?;
    // Receive capability only. `parse_receive_grant` refuses an ACEPN-VIEW
    // grant, so a payer can never end up holding the recipient's viewing key.
    let parsed = parse_receive_grant(recipient_grant)?;
    let grant_period = parsed.period;
    let recipient_keys = parsed.keys;
    let recipient_owners = parsed.owners;
    // Spread payments across the recipient's published diversifiers instead of
    // always using the first; they are unlinkable to anyone without the
    // viewing key, and the index travels in the opening so the recipient can
    // rebuild the diversifier when spending. Compact payment addresses carry
    // an explicit diversifier index that must win over list position 0.
    let recipient_index = (random_32()[0] as usize) % recipient_owners.len();
    let recipient_owner = recipient_owners[recipient_index];
    let recipient_diversifier_index = parsed
        .forced_diversifier_index
        .unwrap_or(recipient_index as u64);

    let mut chosen: Option<(SpentNoteDraft, u64, [u8; 32], [u8; 32], [u8; 32], [u8; 32])> = None;
    for draft in drafts {
        let amount = json_u64(&draft.amount, "spent amount")?;
        if amount < send_amount.saturating_add(PRIVATE_NOTE_FEE) {
            continue;
        }
        let vk = viewing_key(&rev, draft.period);
        let diversifier = diversifier_at(&vk, draft.diversifier_index);
        let rho = parse_hex32(&draft.rho, "rho")?;
        let rseed = parse_hex32(&draft.rseed, "rseed")?;
        let better = chosen
            .as_ref()
            .map(|(_, current, _, _, _, _)| amount < *current)
            .unwrap_or(true);
        if better {
            chosen = Some((draft, amount, vk, diversifier, rho, rseed));
        }
    }
    let (draft, input_amount, sender_vk, diversifier, rho, rseed) = chosen.ok_or_else(|| {
        format!(
            "no private note covers {send_amount} plus the {PRIVATE_NOTE_FEE} in-band fee"
        )
    })?;
    let change_amount = input_amount - send_amount - PRIVATE_NOTE_FEE;
    let sender_owner = owner_commitment(&viewing_key_commitment(&sender_vk), &diversifier);
    let commitment = note_commitment(NATIVE_ACE_ASSET, input_amount, sender_owner, rho, rseed);

    let mut created = Vec::new();
    let mut encrypted_outputs = Vec::new();
    let (pay, pay_env) = created_output(
        NATIVE_ACE_ASSET,
        send_amount,
        recipient_owner,
        &recipient_keys,
        grant_period,
        recipient_diversifier_index,
    )?;
    created.push(pay);
    encrypted_outputs.push(pay_env);
    if change_amount > 0 {
        let (change, change_env) = created_output(
            NATIVE_ACE_ASSET,
            change_amount,
            sender_owner,
            &note_enc_keys(&sender_vk),
            draft.period,
            draft.diversifier_index,
        )?;
        created.push(change);
        encrypted_outputs.push(change_env);
    }
    pad_output_slots(NATIVE_ACE_ASSET, &mut created, &mut encrypted_outputs)?;

    Ok(TransferPlan {
        spent: vec![SpentOpeningWire {
            period: draft.period,
            diversifier: to_hex(&diversifier),
            asset_id: to_hex(&NATIVE_ACE_ASSET),
            amount: input_amount.to_string(),
            rho: to_hex(&rho),
            rseed: to_hex(&rseed),
            commitment: to_hex(&commitment),
            position: draft.position,
        }],
        created,
        encrypted_outputs,
        send_amount,
        change_amount,
        fee: PRIVATE_NOTE_FEE,
    })
}

/// Plan a 1-in Unshield: release `public_amount` to transparent `to_idcom`,
/// keep optional change as a private note. Merkle siblings stay empty — the
/// node fills them at prove time.
pub fn plan_unshield(
    mnemonic: &str,
    passphrase: &str,
    spent_notes_json: &str,
    to_idcom_hex: &str,
    public_amount: u64,
) -> Result<UnshieldPlan, String> {
    if public_amount == 0 {
        return Err("unshield amount must be greater than zero".into());
    }
    if !is_private_note_denomination(public_amount) {
        return Err(format!(
            "amount {public_amount} is not a permitted denomination (1, 2, or 5 × 10^k raw units)"
        ));
    }
    let to_idcom = parse_hex32(to_idcom_hex, "to_idcom")?;
    let rev = recover_rev(mnemonic, passphrase)?;
    let drafts: Vec<SpentNoteDraft> = serde_json::from_str(spent_notes_json)
        .map_err(|e| format!("spent notes: {e}"))?;

    let mut chosen: Option<(SpentNoteDraft, u64, [u8; 32], [u8; 32], [u8; 32], [u8; 32])> = None;
    for draft in drafts {
        let amount = json_u64(&draft.amount, "spent amount")?;
        if amount < public_amount.saturating_add(PRIVATE_NOTE_FEE) {
            continue;
        }
        let vk = viewing_key(&rev, draft.period);
        let diversifier = diversifier_at(&vk, draft.diversifier_index);
        let rho = parse_hex32(&draft.rho, "rho")?;
        let rseed = parse_hex32(&draft.rseed, "rseed")?;
        let better = chosen
            .as_ref()
            .map(|(_, current, _, _, _, _)| amount < *current)
            .unwrap_or(true);
        if better {
            chosen = Some((draft, amount, vk, diversifier, rho, rseed));
        }
    }
    let (draft, input_amount, sender_vk, diversifier, rho, rseed) = chosen.ok_or_else(|| {
        format!(
            "no private note covers {public_amount} plus the {PRIVATE_NOTE_FEE} in-band fee"
        )
    })?;
    let change_amount = input_amount - public_amount - PRIVATE_NOTE_FEE;
    let sender_owner = owner_commitment(&viewing_key_commitment(&sender_vk), &diversifier);
    let commitment = note_commitment(NATIVE_ACE_ASSET, input_amount, sender_owner, rho, rseed);

    let mut created = Vec::new();
    let mut encrypted_outputs = Vec::new();
    if change_amount > 0 {
        let (change, change_env) = created_output(
            NATIVE_ACE_ASSET,
            change_amount,
            sender_owner,
            &note_enc_keys(&sender_vk),
            draft.period,
            draft.diversifier_index,
        )?;
        created.push(change);
        encrypted_outputs.push(change_env);
    }
    pad_output_slots(NATIVE_ACE_ASSET, &mut created, &mut encrypted_outputs)?;

    Ok(UnshieldPlan {
        spent: vec![SpentOpeningWire {
            period: draft.period,
            diversifier: to_hex(&diversifier),
            asset_id: to_hex(&NATIVE_ACE_ASSET),
            amount: input_amount.to_string(),
            rho: to_hex(&rho),
            rseed: to_hex(&rseed),
            commitment: to_hex(&commitment),
            position: draft.position,
        }],
        created,
        encrypted_outputs,
        public_amount,
        change_amount,
        fee: PRIVATE_NOTE_FEE,
        to_idcom: to_hex(&to_idcom),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_runtime::types::private_note::{
        EncryptedNote, NoteCommitment, PrivateAssetId, PrivateNoteOp, PrivateOutput, Shield,
    };
    use std::sync::OnceLock;

    fn test_wallet() -> &'static (String, String) {
        static WALLET: OnceLock<(String, String)> = OnceLock::new();
        WALLET.get_or_init(|| {
            let passphrase = "pn-test-pass".to_string();
            let entity = ACEGFCore::generate_ace_internal(&passphrase, None).expect("test wallet");
            (entity.mnemonic.to_string(), passphrase)
        })
    }

    fn m() -> &'static str {
        &test_wallet().0
    }

    fn p() -> &'static str {
        &test_wallet().1
    }

    #[test]
    fn viewing_keys_survive_passphrase_rotate() {
        let pass1 = "pn-rotate-1";
        let pass2 = "pn-rotate-2";
        let entity = ACEGFCore::generate_ace_internal(pass1, None).unwrap();
        let grant1 = grant_for_mnemonic(&entity.mnemonic, pass1, 1, 1).unwrap();
        let rotated = ACEGFCore::change_passphrase_internal(&entity.mnemonic, pass1, pass2, None)
            .expect("rotate");
        let grant2 = grant_for_mnemonic(&rotated, pass2, 1, 1).unwrap();
        assert_eq!(grant1.viewing_key, grant2.viewing_key);
        assert_eq!(grant1.nullifier_key, grant2.nullifier_key);
        assert!(grant_for_mnemonic(&entity.mnemonic, pass2, 1, 1).is_err());
    }

    #[test]
    fn viewing_keys_are_bounded_to_a_period() {
        let grant_a = grant_for_mnemonic(m(), p(), 7, 4).unwrap();
        let grant_b = grant_for_mnemonic(m(), p(), 8, 4).unwrap();
        assert_ne!(grant_a.viewing_key, grant_b.viewing_key);
        assert_ne!(grant_a.recipient_hint, grant_b.recipient_hint);
        for cm in &grant_a.owner_commitments {
            assert!(!grant_b.owner_commitments.contains(cm));
        }
        let parsed = parse_grant(&grant_a.grant).unwrap();
        assert_eq!(parsed.0, 7);
        assert_eq!(hex::encode(parsed.1), grant_a.viewing_key);
    }

    #[test]
    fn period_nullifier_changes_with_position() {
        let grant = grant_for_mnemonic(m(), p(), 9, 1).unwrap();
        let shield = encode_shield(
            m(),
            p(),
            &hex::encode([0x11u8; 32]),
            1_000_000_000,
            9,
            0,
        )
        .unwrap();
        let a = nullifier_hex(&grant.nullifier_key, &shield.commitment, 0).unwrap();
        let b = nullifier_hex(&grant.nullifier_key, &shield.commitment, 0).unwrap();
        let c = nullifier_hex(&grant.nullifier_key, &shield.commitment, 1).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    /// Shield a note for `period` and return its commitment and the nullifier
    /// the spend circuit publishes for it at `position`.
    #[cfg(feature = "private-note-prove")]
    fn published_nullifier(period: u64, index: u64, position: u64) -> (String, String) {
        use crate::private_note_prover::{
            spend_witness_from_openings, CreatedNoteOpening, SpentNoteOpening,
        };
        use crate::zk_prover::private_note_prover::public_inputs_from_witness;
        use zk_ace::stwo::private_note::{SpendKind, PRIVATE_NOTE_MERKLE_DEPTH};
        use zk_ace::stwo::types::bytes32_from_elements;

        let shield =
            encode_shield(m(), p(), &hex::encode([0x11u8; 32]), 1_000_000_000, period, index)
                .unwrap();
        let rev = recover_rev(m(), p()).unwrap();
        let opening = SpentNoteOpening {
            period,
            diversifier: diversifier_at(&viewing_key(&rev, period), index),
            asset_id: NATIVE_ACE_ASSET,
            amount: shield.amount,
            rho: parse_hex32(&shield.rho, "rho").unwrap(),
            rseed: parse_hex32(&shield.rseed, "rseed").unwrap(),
            position,
            siblings: vec![[0u8; 32]; PRIVATE_NOTE_MERKLE_DEPTH],
        };
        let change = CreatedNoteOpening {
            asset_id: NATIVE_ACE_ASSET,
            amount: shield.amount,
            owner_commitment: parse_hex32(&shield.owner_commitment, "owner").unwrap(),
            rho: random_canonical_bytes32(),
            rseed: random_canonical_bytes32(),
        };
        let witness = spend_witness_from_openings(
            &rev,
            SpendKind::Transfer,
            NATIVE_ACE_ASSET,
            &[opening],
            &[change],
            0,
            0,
            [0u8; 32],
        )
        .unwrap();
        let published =
            hex::encode(bytes32_from_elements(&public_inputs_from_witness(&witness).nullifiers[0]));
        (shield.commitment, published)
    }

    /// Regression: the circuit keyed nullifiers by the period-independent
    /// spend-key commitment while the wallet keys them by the period nullifier
    /// key, so a restored wallet and a period-grant auditor never saw a spent
    /// note as spent.
    #[cfg(feature = "private-note-prove")]
    #[test]
    fn a_period_grant_derives_the_nullifier_the_circuit_publishes() {
        let (period, position) = (9, 5);
        let (commitment, published) = published_nullifier(period, 2, position);

        // The owner after a restore, and an auditor holding only the grant.
        let restored = grant_for_mnemonic(m(), p(), period, 1).unwrap();
        assert_eq!(
            nullifier_hex(&restored.nullifier_key, &commitment, position).unwrap(),
            published
        );
        let (_, _, auditor_nk) = parse_grant(&restored.grant).unwrap();
        assert_eq!(
            nullifier_hex(&hex::encode(auditor_nk.unwrap()), &commitment, position).unwrap(),
            published
        );
    }

    /// The grant of one period reveals nothing about spends of another: its
    /// nullifier key yields a different nullifier for another period's note.
    #[cfg(feature = "private-note-prove")]
    #[test]
    fn a_period_grant_does_not_reveal_spends_of_another_period() {
        let position = 3;
        let (commitment, published) = published_nullifier(10, 0, position);
        let other = grant_for_mnemonic(m(), p(), 11, 1).unwrap();
        assert_ne!(
            nullifier_hex(&other.nullifier_key, &commitment, position).unwrap(),
            published
        );
        let own = grant_for_mnemonic(m(), p(), 10, 1).unwrap();
        assert_eq!(nullifier_hex(&own.nullifier_key, &commitment, position).unwrap(), published);
    }

    #[test]
    fn viewing_key_is_not_a_spend_key() {
        let rev = recover_rev(m(), p()).unwrap();
        let vk = viewing_key(&rev, 1);
        let spend = spend_key_commitment(&rev);
        assert_ne!(viewing_key_commitment(&vk), spend);
        assert_ne!(vk, nullifier_key(&rev, 1));
    }

    #[test]
    fn shield_payload_matches_runtime_bincode() {
        let plan = encode_shield(
            m(),
            p(),
            &hex::encode([0x11u8; 32]),
            1_000_000_000,
            9,
            0,
        )
        .unwrap();
        assert!(plan.payload_hex.starts_with("60"));
        let payload = hex::decode(&plan.payload_hex).unwrap();
        assert_eq!(payload[0], PRIVATE_NOTE_OPCODE);
        let wire: WirePrivateNoteOp = bincode::deserialize(&payload[1..]).unwrap();
        let WirePrivateNoteOp::Shield(wire) = wire;
        let runtime = PrivateNoteOp::Shield(Shield {
            from_idcom: wire.from_idcom,
            asset_id: PrivateAssetId(wire.asset_id),
            public_amount: wire.public_amount,
            output: PrivateOutput {
                commitment: NoteCommitment(wire.output.commitment),
                encrypted_notes: wire
                    .output
                    .encrypted_notes
                    .iter()
                    .map(|n| EncryptedNote {
                        recipient_hint: n.recipient_hint,
                        envelope_version: n.envelope_version,
                        envelope: n.envelope.clone(),
                    })
                    .collect(),
            },
            owner_commitment: wire.owner_commitment,
            rho: wire.rho,
            rseed: wire.rseed,
        });
        let runtime_bytes = bincode::serialize(&runtime).expect("runtime bincode");
        assert_eq!(
            &payload[1..],
            runtime_bytes.as_slice(),
            "wallet shield bincode must match ace-runtime PrivateNoteOp"
        );
        assert!(runtime.validate_shape().is_ok());
        let opened = decrypt_opening(
            &grant_for_mnemonic(m(), p(), 9, 1)
                .unwrap()
                .viewing_key,
            &hex::encode(&wire.output.encrypted_notes[0].envelope),
        )
        .unwrap();
        assert_eq!(opened.amount, 1_000_000_000);
        assert_eq!(opened.period, 9);
        assert_eq!(hex::encode(wire.output.commitment), plan.commitment);
        assert_eq!(plan.rho.len(), 64);
        assert_eq!(plan.rseed.len(), 64);
    }

    #[test]
    fn plan_transfer_pays_recipient_and_keeps_change() {
        let shield = encode_shield(
            m(),
            p(),
            &hex::encode([0x11u8; 32]),
            2_000_000_000,
            9,
            0,
        )
        .unwrap();
        let recipient = grant_for_mnemonic(m(), p(), 9, 8).unwrap();
        let spent = serde_json::json!([{
            "amount": shield.amount.to_string(),
            "period": shield.period,
            "diversifier_index": shield.diversifier_index,
            "rho": shield.rho,
            "rseed": shield.rseed,
            "position": 0
        }]);
        let plan = plan_transfer(
            m(),
            p(),
            &spent.to_string(),
            &recipient.receive_grant,
            1_000_000_000,
        )
        .unwrap();
        assert_eq!(plan.fee, PRIVATE_NOTE_FEE);
        assert_eq!(plan.send_amount, 1_000_000_000);
        assert_eq!(plan.change_amount, 2_000_000_000 - 1_000_000_000 - PRIVATE_NOTE_FEE);
        assert_eq!(plan.spent.len(), 1);
        assert_eq!(plan.created.len(), 2);
        let spent_json = serde_json::to_value(&plan.spent[0]).unwrap();
        assert!(spent_json.get("rev").is_none(), "REV must not leave the planner");
        let paid = decrypt_opening(&recipient.viewing_key, &plan.encrypted_outputs[0].envelope).unwrap();
        assert_eq!(paid.amount, 1_000_000_000);
        let change = decrypt_opening(
            &grant_for_mnemonic(m(), p(), 9, 1)
                .unwrap()
                .viewing_key,
            &plan.encrypted_outputs[1].envelope,
        )
        .unwrap();
        assert_eq!(change.amount, plan.change_amount);
    }

    #[test]
    fn plan_unshield_pads_the_unused_output_slot() {
        let shield = encode_shield(
            m(),
            p(),
            &hex::encode([0x22u8; 32]),
            2_000_000_000,
            9,
            0,
        )
        .unwrap();
        let spent = serde_json::json!([{
            "amount": shield.amount.to_string(),
            "period": shield.period,
            "diversifier_index": shield.diversifier_index,
            "rho": shield.rho,
            "rseed": shield.rseed,
            "position": 0
        }]);
        let plan = plan_unshield(
            m(),
            p(),
            &spent.to_string(),
            &hex::encode([0x33u8; 32]),
            1_000_000_000,
        )
        .unwrap();
        assert_eq!(plan.encrypted_outputs.len(), 2);
        assert_eq!(plan.created.len(), 2);
        assert!(plan.change_amount > 0);
        let vk = grant_for_mnemonic(m(), p(), 9, 1).unwrap().viewing_key;
        let change = decrypt_opening(&vk, &plan.encrypted_outputs[0].envelope).unwrap();
        assert_eq!(change.amount, plan.change_amount);
        assert!(
            decrypt_opening(&vk, &plan.encrypted_outputs[1].envelope).is_err(),
            "padding slot must not be readable with the sender viewing key"
        );
        assert_eq!(plan.created[1].amount, "0");
    }

    /// The published capability must not let its holder read anything.
    #[test]
    fn receive_grant_carries_no_viewing_key() {
        let grant = grant_for_mnemonic(m(), p(), 11, 8).unwrap();
        let receive = &grant.receive_grant;

        assert!(receive.starts_with(RECEIVE_PREFIX));
        assert!(
            !receive.contains(&grant.viewing_key),
            "receive grant must never embed the viewing key"
        );
        assert!(
            !receive.contains(&grant.nullifier_key),
            "receive grant must never embed the nullifier key"
        );

        let parsed = parse_receive_grant(receive).unwrap();
        assert_eq!(parsed.period, 11);
        assert_eq!(hex::encode(parsed.keys.x25519), grant.note_enc_pubkey);
        assert_eq!(hex::encode(&parsed.keys.ml_kem[..]), grant.note_kem_pubkey);
        assert_eq!(parsed.owners.len(), RECEIVE_DIVERSIFIERS as usize);
        assert_eq!(parsed.forced_diversifier_index, None);
        // The note-encryption key is a public point, not the secret it came from.
        assert_ne!(grant.note_enc_pubkey, grant.viewing_key);
    }

    /// A payer holding only the receive grant must not be able to open notes
    /// written by *other* payers to the same recipient. This is the property
    /// v1 lacked: it handed every payer a key that decrypted the whole period.
    #[test]
    fn payer_with_receive_grant_cannot_read_other_payers_notes() {
        let recipient = grant_for_mnemonic(m(), p(), 12, 8).unwrap();
        let parsed = parse_receive_grant(&recipient.receive_grant).unwrap();

        let opening = NoteOpening {
            v: PRIVATE_NOTE_VERSION,
            amount: 5_000_000_000,
            asset_id: to_hex(&NATIVE_ACE_ASSET),
            owner_commitment: to_hex(&parsed.owners[0]),
            rho: to_hex(&random_32()),
            rseed: to_hex(&random_32()),
            period: 12,
            diversifier_index: 0,
        };
        let (envelope, _) = encrypt_opening_v3(&parsed.keys, &opening).unwrap();
        assert_eq!(envelope[0], ENVELOPE_V3);
        let envelope_hex = to_hex(&envelope);

        // The recipient can read it.
        let opened = decrypt_opening(&recipient.viewing_key, &envelope_hex).unwrap();
        assert_eq!(opened.amount, 5_000_000_000);

        // Everything a payer holds is public, and none of it opens the note.
        assert!(decrypt_opening(&recipient.note_enc_pubkey, &envelope_hex).is_err());
        for owner in &recipient.owner_commitments {
            assert!(decrypt_opening(owner, &envelope_hex).is_err());
        }
        // Nor does an unrelated wallet's viewing key.
        let stranger_pass = "pn-stranger-pass";
        let stranger_entity = ACEGFCore::generate_ace_internal(stranger_pass, None).unwrap();
        let stranger =
            grant_for_mnemonic(&stranger_entity.mnemonic, stranger_pass, 12, 8).unwrap();
        assert!(decrypt_opening(&stranger.viewing_key, &envelope_hex).is_err());
    }

    /// The on-chain detection tag must differ per note. In v1 it was
    /// `H(viewing_key)`, so every note to one recipient in a period carried an
    /// identical tag and was publicly groupable.
    #[test]
    fn detection_tags_do_not_link_notes_to_one_recipient() {
        let recipient = grant_for_mnemonic(m(), p(), 13, 8).unwrap();
        let parsed = parse_receive_grant(&recipient.receive_grant).unwrap();
        let opening = NoteOpening {
            v: PRIVATE_NOTE_VERSION,
            amount: 1_000_000_000,
            asset_id: to_hex(&NATIVE_ACE_ASSET),
            owner_commitment: to_hex(&parsed.owners[0]),
            rho: to_hex(&random_32()),
            rseed: to_hex(&random_32()),
            period: 13,
            diversifier_index: 0,
        };

        let mut tags = std::collections::BTreeSet::new();
        for _ in 0..16 {
            let (envelope, tag) = encrypt_opening_v3(&parsed.keys, &opening).unwrap();
            tags.insert(to_hex(&tag));
            // The recipient can still recognise its own note from the tag.
            let vk = parse_hex32(&recipient.viewing_key, "vk").unwrap();
            assert_eq!(envelope_hint(&vk, &envelope), Some(tag));
        }
        assert_eq!(tags.len(), 16, "detection tags must be unlinkable");
        // And the legacy per-period constant is not one of them.
        assert!(!tags.contains(&recipient.recipient_hint));
    }

    /// A viewing grant is a decryption key. Paying to one would hand the payer
    /// exactly what the receive grant exists to withhold.
    #[test]
    fn plan_transfer_refuses_a_viewing_grant_as_the_payment_target() {
        let shield = encode_shield(
            m(),
            p(),
            &hex::encode([0x11u8; 32]),
            2_000_000_000,
            9,
            0,
        )
        .unwrap();
        let spent = serde_json::json!([{
            "amount": shield.amount.to_string(),
            "period": shield.period,
            "diversifier_index": shield.diversifier_index,
            "rho": shield.rho,
            "rseed": shield.rseed,
            "position": 0
        }]);
        let recipient = grant_for_mnemonic(m(), p(), 9, 8).unwrap();
        let err = plan_transfer(
            m(),
            p(),
            &spent.to_string(),
            &recipient.grant,
            1_000_000_000,
        )
        .unwrap_err();
        assert!(err.contains("ACEPN-RECV"), "{err}");
        assert!(parse_receive_grant(&recipient.grant).is_err());
    }

    /// Notes written before v2 must stay readable, or an existing pool is
    /// stranded by the upgrade.
    #[test]
    fn legacy_v1_envelopes_remain_readable() {
        let grant = grant_for_mnemonic(m(), p(), 14, 4).unwrap();
        let vk = parse_hex32(&grant.viewing_key, "vk").unwrap();
        let opening = NoteOpening {
            v: PRIVATE_NOTE_VERSION,
            amount: 2_000_000_000,
            asset_id: to_hex(&NATIVE_ACE_ASSET),
            owner_commitment: grant.owner_commitments[0].clone(),
            rho: to_hex(&random_32()),
            rseed: to_hex(&random_32()),
            period: 14,
            diversifier_index: 0,
        };
        let legacy = encrypt_opening(&vk, &opening).unwrap();
        assert_eq!(legacy[0], ENVELOPE_V1);
        let opened = decrypt_opening(&grant.viewing_key, &to_hex(&legacy)).unwrap();
        assert_eq!(opened.amount, 2_000_000_000);
    }

    /// Notes written with the X25519-only v2 envelope stay readable and
    /// recognisable after the move to v3.
    #[test]
    fn legacy_v2_envelopes_remain_readable() {
        let grant = grant_for_mnemonic(m(), p(), 16, 4).unwrap();
        let vk = parse_hex32(&grant.viewing_key, "vk").unwrap();
        let opening = NoteOpening {
            v: PRIVATE_NOTE_VERSION,
            amount: 5_000_000_000,
            asset_id: to_hex(&NATIVE_ACE_ASSET),
            owner_commitment: grant.owner_commitments[0].clone(),
            rho: to_hex(&random_32()),
            rseed: to_hex(&random_32()),
            period: 16,
            diversifier_index: 0,
        };
        let (legacy, tag) = encrypt_opening_v2(&note_enc_public(&vk), &opening).unwrap();
        assert_eq!(legacy[0], ENVELOPE_V2);
        assert_eq!(envelope_hint(&vk, &legacy), Some(tag));
        let opened = decrypt_opening(&grant.viewing_key, &to_hex(&legacy)).unwrap();
        assert_eq!(opened.amount, 5_000_000_000);
    }

    /// Every note the wallet writes is sealed with the hybrid v3 envelope, and
    /// a ciphertext that fails ML-KEM decapsulation or carries a swapped KEM
    /// ciphertext does not open.
    #[test]
    fn wallet_writes_hybrid_v3_envelopes() {
        let grant = grant_for_mnemonic(m(), p(), 17, 4).unwrap();
        let shield = encode_shield(m(), p(), &hex::encode([0x11u8; 32]), 1_000_000_000, 17, 0)
            .unwrap();
        let payload = hex::decode(&shield.payload_hex).unwrap();
        let op: WirePrivateNoteOp = bincode::deserialize(&payload[1..]).unwrap();
        let WirePrivateNoteOp::Shield(shield_op) = op;
        let envelope = &shield_op.output.encrypted_notes[0].envelope;
        assert_eq!(envelope[0], ENVELOPE_V3);
        assert!(envelope.len() >= ENVELOPE_V3_MIN_LEN);
        assert_eq!(
            decrypt_opening(&grant.viewing_key, &to_hex(envelope)).unwrap().amount,
            1_000_000_000
        );

        let other = encode_shield(m(), p(), &hex::encode([0x11u8; 32]), 1_000_000_000, 17, 0)
            .unwrap();
        let other_payload = hex::decode(&other.payload_hex).unwrap();
        let WirePrivateNoteOp::Shield(other_op) =
            bincode::deserialize(&other_payload[1..]).unwrap();
        let other_envelope = &other_op.output.encrypted_notes[0].envelope;
        let mut spliced = envelope.clone();
        spliced[33..33 + MlKem768::CT_BYTES]
            .copy_from_slice(&other_envelope[33..33 + MlKem768::CT_BYTES]);
        assert!(decrypt_opening(&grant.viewing_key, &to_hex(&spliced)).is_err());
    }

    /// A v1 receive grant has no ML-KEM key, so paying it would encrypt with
    /// X25519 alone. The payer refuses it.
    #[test]
    fn plan_transfer_refuses_a_v1_receive_grant() {
        let grant = grant_for_mnemonic(m(), p(), 18, 2).unwrap();
        let v1 = format!(
            "{RECEIVE_PREFIX_V1}:18:{}:{}",
            grant.note_enc_pubkey, grant.owner_commitments[0]
        );
        let err = parse_receive_grant(&v1).unwrap_err();
        assert!(err.contains("post-quantum"), "{err}");
    }

    /// Shields are self-payments and must not reuse the per-period tag either.
    #[test]
    fn shield_uses_per_note_tags() {
        let a = encode_shield(m(), p(), &hex::encode([0x11u8; 32]), 1_000_000_000, 15, 0)
            .unwrap();
        let b = encode_shield(m(), p(), &hex::encode([0x11u8; 32]), 1_000_000_000, 15, 0)
            .unwrap();
        assert_ne!(a.recipient_hint, b.recipient_hint);
        let grant = grant_for_mnemonic(m(), p(), 15, 1).unwrap();
        assert_ne!(a.recipient_hint, grant.recipient_hint);
    }

    /// A degenerate peer key must be rejected rather than silently encrypting
    /// under a fixed key.
    #[test]
    fn low_order_note_encryption_key_is_rejected() {
        let opening = NoteOpening {
            v: PRIVATE_NOTE_VERSION,
            amount: 1,
            asset_id: to_hex(&NATIVE_ACE_ASSET),
            owner_commitment: to_hex(&[0u8; 32]),
            rho: to_hex(&random_32()),
            rseed: to_hex(&random_32()),
            period: 1,
            diversifier_index: 0,
        };
        let mut keys = note_enc_keys(&[7u8; 32]);
        keys.x25519 = [0u8; 32];
        assert!(encrypt_opening_v3(&keys, &opening).is_err());
    }
}
