//! Compact confidential payment addresses for private notes.
//!
//! These are **ACE-only** Bech32m strings (`acepn1…` / `acepnt1…` / `acepnd1…`).
//! They encode one receive slot (period + both note-encryption public keys +
//! one `owner_commitment` + diversifier index) so a payer can copy/QR one
//! address instead of a multi-slot `ACEPN-RECV:v2:…` hex grant. The ML-KEM-768
//! key makes the address about 2,000 characters long.
//!
//! They must never reuse native-account HRPs (`ace` / `acet` / `aced`) or
//! foreign-chain address formats. See `docs/CONFIDENTIAL_FINANCE_RECEIVE_PLAN.md`.

use bech32::{self, FromBase32, ToBase32, Variant};

use crate::pqclean_ffi::MlKem768;
use crate::private_note_wallet::{check_note_kem_pubkey, NoteEncKeys};

/// Single-slot payment address version. v3 adds the ML-KEM-768
/// note-encryption key; v2 addresses (X25519 only) are refused.
pub const PAYMENT_ADDRESS_VERSION: u8 = 3;

/// Payload length: version(1) + period(8) + pk_d(32) + ML-KEM key(1184)
/// + owner(32) + diversifier_index(8).
pub const PAYMENT_ADDRESS_PAYLOAD_LEN: usize = 1 + 8 + 32 + MlKem768::EK_BYTES + 32 + 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl PaymentNetwork {
    pub fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "acepn",
            Self::Testnet => "acepnt",
            Self::Devnet => "acepnd",
        }
    }

    pub fn from_hrp(hrp: &str) -> Option<Self> {
        match hrp {
            "acepn" => Some(Self::Mainnet),
            "acepnt" => Some(Self::Testnet),
            "acepnd" => Some(Self::Devnet),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentAddressError {
    Empty,
    MixedCase,
    Checksum,
    UnknownPrefix(String),
    WrongVersion(u8),
    WrongLength,
    InvalidKemKey(String),
    NotPaymentAddress,
}

impl std::fmt::Display for PaymentAddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "payment address is empty"),
            Self::MixedCase => write!(f, "payment address must not mix case"),
            Self::Checksum => write!(f, "payment address checksum is invalid"),
            Self::UnknownPrefix(p) => write!(f, "unknown payment address prefix '{p}'"),
            Self::WrongVersion(v) => write!(
                f,
                "unsupported payment address version {v}; ask the recipient for a current \
                 payment address"
            ),
            Self::WrongLength => write!(
                f,
                "payment address payload must be {PAYMENT_ADDRESS_PAYLOAD_LEN} bytes"
            ),
            Self::InvalidKemKey(e) => write!(f, "{e}"),
            Self::NotPaymentAddress => write!(
                f,
                "not a compact private-note payment address (acepn1… / acepnt1… / acepnd1…)"
            ),
        }
    }
}

impl std::error::Error for PaymentAddressError {}

/// Decoded compact payment address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPaymentAddress {
    pub period: u64,
    pub keys: NoteEncKeys,
    pub owner_commitment: [u8; 32],
    pub diversifier_index: u64,
    pub network: PaymentNetwork,
}

/// True when `s` looks like a compact payment address HRP (before checksum verify).
pub fn looks_like_payment_address(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.starts_with("acepnt1") || lower.starts_with("acepnd1") || lower.starts_with("acepn1")
}

/// Encode one receive slot as a compact Bech32m payment address.
pub fn encode_payment_address(
    period: u64,
    keys: &NoteEncKeys,
    owner_commitment: &[u8; 32],
    diversifier_index: u64,
    network: PaymentNetwork,
) -> String {
    let mut payload = Vec::with_capacity(PAYMENT_ADDRESS_PAYLOAD_LEN);
    payload.push(PAYMENT_ADDRESS_VERSION);
    payload.extend_from_slice(&period.to_le_bytes());
    payload.extend_from_slice(&keys.x25519);
    payload.extend_from_slice(&keys.ml_kem[..]);
    payload.extend_from_slice(owner_commitment);
    payload.extend_from_slice(&diversifier_index.to_le_bytes());
    bech32::encode(network.hrp(), payload.to_base32(), Variant::Bech32m)
        .expect("HRP and payload are valid Bech32m inputs")
}

/// Decode a compact payment address. Does not pin a network.
pub fn decode_payment_address(address: &str) -> Result<DecodedPaymentAddress, PaymentAddressError> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(PaymentAddressError::Empty);
    }
    if !looks_like_payment_address(trimmed) {
        return Err(PaymentAddressError::NotPaymentAddress);
    }
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    if has_upper && has_lower {
        return Err(PaymentAddressError::MixedCase);
    }
    let (hrp, data, variant) =
        bech32::decode(&trimmed.to_ascii_lowercase()).map_err(|_| PaymentAddressError::Checksum)?;
    if variant != Variant::Bech32m {
        return Err(PaymentAddressError::Checksum);
    }
    let Some(network) = PaymentNetwork::from_hrp(&hrp) else {
        return Err(PaymentAddressError::UnknownPrefix(hrp));
    };
    let bytes = Vec::<u8>::from_base32(&data).map_err(|_| PaymentAddressError::Checksum)?;
    if bytes.first() != Some(&PAYMENT_ADDRESS_VERSION) {
        return Err(PaymentAddressError::WrongVersion(bytes.first().copied().unwrap_or(0)));
    }
    if bytes.len() != PAYMENT_ADDRESS_PAYLOAD_LEN {
        return Err(PaymentAddressError::WrongLength);
    }
    let mut period_bytes = [0u8; 8];
    period_bytes.copy_from_slice(&bytes[1..9]);
    let period = u64::from_le_bytes(period_bytes);
    let mut pk_d = [0u8; 32];
    pk_d.copy_from_slice(&bytes[9..41]);
    let kem_end = 41 + MlKem768::EK_BYTES;
    let mut ml_kem = Box::new([0u8; MlKem768::EK_BYTES]);
    ml_kem.copy_from_slice(&bytes[41..kem_end]);
    check_note_kem_pubkey(&ml_kem).map_err(PaymentAddressError::InvalidKemKey)?;
    let mut owner = [0u8; 32];
    owner.copy_from_slice(&bytes[kem_end..kem_end + 32]);
    let mut index_bytes = [0u8; 8];
    index_bytes.copy_from_slice(&bytes[kem_end + 32..kem_end + 40]);
    let diversifier_index = u64::from_le_bytes(index_bytes);
    Ok(DecodedPaymentAddress {
        period,
        keys: NoteEncKeys { x25519: pk_d, ml_kem },
        owner_commitment: owner,
        diversifier_index,
        network,
    })
}

/// Expand a compact payment address into a single-slot `ACEPN-RECV:v2` grant string.
///
/// An `ACEPN-RECV` grant carries no diversifier index (a payer uses the list
/// position, 0 here), so only an index-0 address can be expanded; any other
/// index would pay a note its owner cannot spend. Pass such an address to
/// [`parse_receive_grant`], which keeps the index.
pub fn payment_address_to_receive_grant(address: &str) -> Result<String, String> {
    let decoded = decode_payment_address(address).map_err(|e| e.to_string())?;
    if decoded.diversifier_index != 0 {
        return Err(format!(
            "payment address uses diversifier index {}; it cannot be expanded to an ACEPN-RECV grant",
            decoded.diversifier_index
        ));
    }
    Ok(crate::private_note_wallet::format_receive_grant(
        decoded.period,
        &decoded.keys,
        &[decoded.owner_commitment],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_note_wallet::note_enc_keys;

    fn keys(seed: u8) -> NoteEncKeys {
        note_enc_keys(&[seed; 32])
    }

    #[test]
    fn roundtrip_testnet_nonzero_index() {
        let pk = keys(0x11);
        let owner = [0x22u8; 32];
        let addr = encode_payment_address(42, &pk, &owner, 5, PaymentNetwork::Testnet);
        assert!(addr.starts_with("acepnt1"));
        let decoded = decode_payment_address(&addr).unwrap();
        assert_eq!(decoded.period, 42);
        assert_eq!(decoded.keys, pk);
        assert_eq!(decoded.owner_commitment, owner);
        assert_eq!(decoded.diversifier_index, 5);
        assert_eq!(decoded.network, PaymentNetwork::Testnet);
    }

    #[test]
    fn expands_to_single_slot_recv_grant() {
        let pk = keys(0xAB);
        let owner = [0xCDu8; 32];
        let addr = encode_payment_address(7, &pk, &owner, 0, PaymentNetwork::Mainnet);
        let grant = payment_address_to_receive_grant(&addr).unwrap();
        assert!(grant.starts_with("ACEPN-RECV:v2:7:"));
        let parsed = crate::private_note_wallet::parse_receive_grant(&grant).unwrap();
        assert_eq!(parsed.period, 7);
        assert_eq!(parsed.keys, pk);
        assert_eq!(parsed.owners, vec![owner]);
        assert_eq!(parsed.forced_diversifier_index, None);
    }

    #[test]
    fn refuses_to_expand_a_non_zero_diversifier_index() {
        let addr = encode_payment_address(7, &keys(0xAB), &[0xCDu8; 32], 3, PaymentNetwork::Testnet);
        assert!(payment_address_to_receive_grant(&addr)
            .unwrap_err()
            .contains("diversifier index 3"));
    }

    #[test]
    fn parse_receive_grant_preserves_compact_diversifier_index() {
        let pk = keys(0x01);
        let owner = [0x02u8; 32];
        let addr = encode_payment_address(9, &pk, &owner, 4, PaymentNetwork::Devnet);
        let parsed = crate::private_note_wallet::parse_receive_grant(&addr).unwrap();
        assert_eq!(parsed.period, 9);
        assert_eq!(parsed.keys, pk);
        assert_eq!(parsed.owners, vec![owner]);
        assert_eq!(parsed.forced_diversifier_index, Some(4));
    }

    /// A v2 address carries no ML-KEM key; paying it would encrypt the note
    /// with X25519 alone, so it is refused.
    #[test]
    fn refuses_a_v2_address_without_an_ml_kem_key() {
        let mut payload = vec![2u8];
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.extend_from_slice(&[0x11u8; 32]);
        payload.extend_from_slice(&[0x22u8; 32]);
        payload.extend_from_slice(&0u64.to_le_bytes());
        let addr = bech32::encode("acepnt", payload.to_base32(), Variant::Bech32m).unwrap();
        assert_eq!(decode_payment_address(&addr), Err(PaymentAddressError::WrongVersion(2)));
        assert!(crate::private_note_wallet::parse_receive_grant(&addr).is_err());
    }

    #[test]
    fn rejects_mixed_case_and_native_hrp() {
        let pk = keys(3);
        let owner = [4u8; 32];
        let addr = encode_payment_address(1, &pk, &owner, 0, PaymentNetwork::Testnet);
        let mixed = {
            let mut c: Vec<char> = addr.chars().collect();
            if let Some(i) = c.iter().position(|&ch| ch == '1') {
                if let Some(ch) = c.get_mut(i + 2) {
                    *ch = ch.to_ascii_uppercase();
                }
            }
            c.into_iter().collect::<String>()
        };
        assert!(decode_payment_address(&mixed).is_err());
        assert!(decode_payment_address(
            "acet1qpa857n60fa857n60fa857n60fa857n60fa857n60fa857n60fa85wftlgc"
        )
        .is_err());
    }
}
