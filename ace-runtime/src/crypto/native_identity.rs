//! Canonical native identity: chain-bound Poseidon commitment.
//!
//! Instantiates ZK-ACE C1 as:
//! `id_com = Poseidon2(preimage || ACE_NATIVE_ID_DOMAIN || chain_id)`.
//! The 32-byte salt is a protocol constant, not a wallet-chosen value.
//! ace-gf is the only crate allowed to supply REV as that preimage.

use bech32::{self, FromBase32, ToBase32, Variant};

/// C1 salt that isolates native account identity from every other Poseidon use.
///
/// Must stay 32 bytes. Wallets, the STARK circuit, and runtime tests share this
/// exact encoding — do not reorder C1 inputs.
pub const ACE_NATIVE_ID_DOMAIN: [u8; 32] = *b"ACE-NATIVE-ID-DOMAIN-v1\0\0\0\0\0\0\0\0\0";

/// Witness version / type nibble encoded as Bech32m `q` after the HRP separator.
pub const NATIVE_ADDRESS_TYPE: u8 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl NativeNetwork {
    pub fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "ace",
            Self::Testnet => "acet",
            Self::Devnet => "aced",
        }
    }

    pub fn from_hrp(hrp: &str) -> Option<Self> {
        match hrp {
            "ace" => Some(Self::Mainnet),
            "acet" => Some(Self::Testnet),
            "aced" => Some(Self::Devnet),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeAddressError {
    Empty,
    MixedCase,
    Checksum,
    UnknownPrefix(String),
    WrongNetwork { got: String, expected: &'static str },
    WrongType,
    WrongLength,
    HexRejected,
    InvalidIdCom,
    XidRejected,
}

impl std::fmt::Display for NativeAddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "native address is empty"),
            Self::MixedCase => write!(f, "native address must not mix case"),
            Self::Checksum => write!(f, "native address checksum is invalid"),
            Self::UnknownPrefix(p) => write!(f, "unknown native address prefix '{p}'"),
            Self::WrongNetwork { got, expected } => {
                write!(f, "native address prefix '{got}' is not '{expected}'")
            }
            Self::WrongType => write!(f, "address is not a native identity account"),
            Self::WrongLength => write!(f, "native address payload must be 32 bytes"),
            Self::HexRejected => {
                write!(
                    f,
                    "hex is not a native address; use Bech32m ace1q… / acet1q…"
                )
            }
            Self::InvalidIdCom => {
                write!(
                    f,
                    "not a native address (ace1q… / acet1q… / aced1q…) or 32-byte id_com hex"
                )
            }
            Self::XidRejected => {
                write!(f, "XID is not a native account id")
            }
        }
    }
}

impl std::error::Error for NativeAddressError {}

/// Encode a 32-byte native identity as Bech32m (`ace1q…` / `acet1q…` / `aced1q…`).
pub fn encode_native_address(id: &[u8; 32], network: NativeNetwork) -> String {
    let mut payload = Vec::with_capacity(33);
    payload.push(NATIVE_ADDRESS_TYPE);
    payload.extend_from_slice(id);
    bech32::encode(network.hrp(), payload.to_base32(), Variant::Bech32m)
        .expect("HRP and payload are valid Bech32m inputs")
}

fn looks_like_hex(s: &str) -> bool {
    let t = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Bech32m native account (`ace1q…` / `acet1q…` / `aced1q…`). Check `acet`/`aced` before `ace`.
pub fn looks_like_native_address(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.starts_with("acet1") || lower.starts_with("aced1") || lower.starts_with("ace1")
}

/// Decode Bech32m without pinning an HRP. `id_com` bytes are the payload.
pub fn decode_native_address_any(
    address: &str,
) -> Result<([u8; 32], NativeNetwork), NativeAddressError> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(NativeAddressError::Empty);
    }
    if looks_like_hex(trimmed) {
        return Err(NativeAddressError::HexRejected);
    }
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    if has_upper && has_lower {
        return Err(NativeAddressError::MixedCase);
    }
    let (hrp, data, variant) =
        bech32::decode(&trimmed.to_ascii_lowercase()).map_err(|_| NativeAddressError::Checksum)?;
    if variant != Variant::Bech32m {
        return Err(NativeAddressError::Checksum);
    }
    let Some(network) = NativeNetwork::from_hrp(&hrp) else {
        return Err(NativeAddressError::UnknownPrefix(hrp));
    };
    let bytes = Vec::<u8>::from_base32(&data).map_err(|_| NativeAddressError::Checksum)?;
    if bytes.len() != 33 {
        return Err(NativeAddressError::WrongLength);
    }
    if bytes[0] != NATIVE_ADDRESS_TYPE {
        return Err(NativeAddressError::WrongType);
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&bytes[1..]);
    Ok((id, network))
}

/// Decode a Bech32m native address. Rejects hex, XID, mixed case, and other networks.
pub fn decode_native_address(
    address: &str,
    expected: NativeNetwork,
) -> Result<[u8; 32], NativeAddressError> {
    let (id, network) = decode_native_address_any(address)?;
    if network != expected {
        return Err(NativeAddressError::WrongNetwork {
            got: network.hrp().to_string(),
            expected: expected.hrp(),
        });
    }
    Ok(id)
}

fn parse_id_com_hex(raw: &str) -> Result<[u8; 32], NativeAddressError> {
    let t = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    if !looks_like_hex(t) {
        return Err(NativeAddressError::InvalidIdCom);
    }
    let bytes = hex::decode(t).map_err(|_| NativeAddressError::InvalidIdCom)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| NativeAddressError::InvalidIdCom)
}

/// Platform account id: 32-byte `id_com` hex (internal), or Bech32m address.
pub fn parse_account_id_str(
    raw: &str,
    expected: NativeNetwork,
) -> Result<[u8; 32], NativeAddressError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NativeAddressError::Empty);
    }
    // Hex first: a 64-char id_com can start with `ace1` / `aced1` and must not
    // be treated as a failed Bech32m string.
    if looks_like_hex(trimmed) {
        return parse_id_com_hex(trimmed);
    }
    if looks_like_native_address(trimmed) {
        return decode_native_address(trimmed, expected);
    }
    Err(NativeAddressError::InvalidIdCom)
}

/// Same as [`parse_account_id_str`] without pinning an HRP (RPC / serde).
pub fn parse_account_id_loose(raw: &str) -> Result<[u8; 32], NativeAddressError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NativeAddressError::Empty);
    }
    if looks_like_hex(trimmed) {
        return parse_id_com_hex(trimmed);
    }
    if looks_like_native_address(trimmed) {
        return decode_native_address_any(trimmed).map(|(id, _)| id);
    }
    Err(NativeAddressError::InvalidIdCom)
}

/// Map a node `chain_id` onto the Bech32m HRP used for display.
pub fn network_for_chain_id(chain_id: u32) -> NativeNetwork {
    match chain_id {
        122_776 => NativeNetwork::Mainnet,
        122_766 => NativeNetwork::Testnet,
        _ => NativeNetwork::Devnet,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_id_domain_is_32_bytes() {
        assert_eq!(ACE_NATIVE_ID_DOMAIN.len(), 32);
        assert!(ACE_NATIVE_ID_DOMAIN.starts_with(b"ACE-NATIVE-ID-DOMAIN-v1"));
    }

    #[test]
    fn bech32m_roundtrip() {
        let id = [0x7Au8; 32];
        let encoded = encode_native_address(&id, NativeNetwork::Testnet);
        assert_eq!(
            encoded,
            "acet1qpa857n60fa857n60fa857n60fa857n60fa857n60fa857n60fa85wftlgc"
        );
        assert_eq!(
            decode_native_address(&encoded, NativeNetwork::Testnet).unwrap(),
            id
        );
        assert_eq!(
            encode_native_address(&[1u8; 32], NativeNetwork::Mainnet),
            "ace1qqqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqsz6a23kz"
        );
        assert_eq!(
            encode_native_address(&[2u8; 32], NativeNetwork::Devnet),
            "aced1qqpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyxvnh6k"
        );
    }

    #[test]
    fn mainnet_and_testnet_chain_ids_map_to_their_prefixes() {
        // Production nodes refuse chain id 1 (Ethereum's); ACE mainnet is 122776.
        assert_eq!(network_for_chain_id(122_776), NativeNetwork::Mainnet);
        assert_eq!(network_for_chain_id(122_766), NativeNetwork::Testnet);
        assert_eq!(network_for_chain_id(1), NativeNetwork::Devnet);
    }

    #[test]
    fn bech32m_rejects_hex() {
        let hex = "aa".repeat(32);
        assert!(matches!(
            decode_native_address(&hex, NativeNetwork::Testnet),
            Err(NativeAddressError::HexRejected)
        ));
    }

    #[test]
    fn bech32m_rejects_wrong_network() {
        let encoded = encode_native_address(&[1u8; 32], NativeNetwork::Mainnet);
        assert!(matches!(
            decode_native_address(&encoded, NativeNetwork::Testnet),
            Err(NativeAddressError::WrongNetwork { .. })
        ));
    }

    #[test]
    fn bech32m_rejects_mixed_case() {
        let encoded = encode_native_address(&[2u8; 32], NativeNetwork::Devnet);
        let mixed = format!("{}{}", &encoded[..6], encoded[6..].to_ascii_uppercase());
        assert!(matches!(
            decode_native_address(&mixed, NativeNetwork::Devnet),
            Err(NativeAddressError::MixedCase)
        ));
    }

    #[test]
    fn parse_account_id_accepts_hex_and_bech32m() {
        let id = [0x7Au8; 32];
        let encoded = encode_native_address(&id, NativeNetwork::Testnet);
        assert_eq!(
            parse_account_id_str(&encoded, NativeNetwork::Testnet).unwrap(),
            id
        );
        assert_eq!(
            parse_account_id_str(&hex::encode(id), NativeNetwork::Testnet).unwrap(),
            id
        );
        assert_eq!(
            parse_account_id_loose(&encoded).unwrap(),
            id
        );
        let mut ace1_hex = [0u8; 32];
        ace1_hex[0] = 0xac;
        ace1_hex[1] = 0xe1;
        assert_eq!(
            parse_account_id_str(&hex::encode(ace1_hex), NativeNetwork::Mainnet).unwrap(),
            ace1_hex
        );
        assert_eq!(
            parse_account_id_loose(&hex::encode(ace1_hex)).unwrap(),
            ace1_hex
        );
    }

    #[test]
    fn founder_recover_id_com_encodes_as_testnet_address() {
        let id = hex::decode("d3802543445ad168fb0c4c0650fdbc66f4313543a7c9cd2012016d2bda51947f")
            .unwrap();
        let id: [u8; 32] = id.try_into().unwrap();
        assert_eq!(
            encode_native_address(&id, NativeNetwork::Testnet),
            "acet1qrfcqf2rg3ddz68mp3xqv58ah3n0gvf4gwnunnfqzgqk62762x287y9s3p2"
        );
    }
}
