//! Encrypted message NFT anti-phishing framing (wallet / builder shared rules).
//!
//! Chain stores opaque envelopes; these helpers validate the **plaintext framing**
//! wallets MUST use for `kind=message` before seal and after decrypt.

use serde_json::Value;
use sha2::{Digest, Sha256};

pub const MESSAGE_FRAMING_VERSION: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryClass {
    MutualContact,
    FirstContact,
    VerifiedIssuer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPolicy {
    NoOpen,
    Confirm,
    AllowlistOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFraming {
    pub version: u64,
    pub sender_id_com_hex: String,
    pub recipient_id_com_hex: String,
    pub recipient_xkem_hash_b64: String,
    pub delivery_class: DeliveryClass,
    pub link_policy: LinkPolicy,
    pub subject: String,
    pub body: String,
    pub official_claim: bool,
    pub link_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FramingError {
    Json,
    BadVersion,
    MissingField(&'static str),
    BadIdCom(&'static str),
    SelfSend,
    UnverifiedOfficialClaim,
    FingerprintMismatch,
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FramingError::Json => write!(f, "invalid message framing JSON"),
            FramingError::BadVersion => write!(f, "unsupported message framing version"),
            FramingError::MissingField(name) => write!(f, "missing field {name}"),
            FramingError::BadIdCom(name) => write!(f, "invalid {name}"),
            FramingError::SelfSend => write!(f, "sender_id_com equals recipient_id_com"),
            FramingError::UnverifiedOfficialClaim => {
                write!(
                    f,
                    "official_claim without verified collection or trusted issuer"
                )
            }
            FramingError::FingerprintMismatch => write!(f, "contact fingerprint mismatch"),
        }
    }
}

impl std::error::Error for FramingError {}

fn normalize_id_com(raw: &str) -> Result<String, FramingError> {
    let hex = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(FramingError::BadIdCom("id_com"));
    }
    Ok(hex.to_ascii_lowercase())
}

fn parse_delivery(v: &str) -> DeliveryClass {
    match v {
        "mutual_contact" => DeliveryClass::MutualContact,
        "verified_issuer" => DeliveryClass::VerifiedIssuer,
        _ => DeliveryClass::FirstContact,
    }
}

fn parse_link_policy(v: &str) -> LinkPolicy {
    match v {
        "confirm" => LinkPolicy::Confirm,
        "allowlist_only" => LinkPolicy::AllowlistOnly,
        _ => LinkPolicy::NoOpen,
    }
}

/// SHA-256(xkem_bytes) as standard Base64 (no pad strip) — mirrors portal `sha256Base64`.
pub fn xkem_hash_b64(xkem_bytes: &[u8]) -> String {
    let digest = Sha256::digest(xkem_bytes);
    base64_encode(&digest)
}

fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

pub fn verify_contact_fingerprint(
    expected_id_com: &str,
    expected_xkem_hash_b64: &str,
    candidate_id_com: &str,
    candidate_xkem_hash_b64: &str,
) -> Result<(), FramingError> {
    let a = normalize_id_com(expected_id_com)?;
    let b = normalize_id_com(candidate_id_com)?;
    if a != b {
        return Err(FramingError::FingerprintMismatch);
    }
    if expected_xkem_hash_b64.trim().is_empty()
        || expected_xkem_hash_b64.trim() != candidate_xkem_hash_b64.trim()
    {
        return Err(FramingError::FingerprintMismatch);
    }
    Ok(())
}

pub fn parse_message_framing(bytes: &[u8]) -> Result<MessageFraming, FramingError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| FramingError::Json)?;
    let obj = v.as_object().ok_or(FramingError::Json)?;
    let version = obj
        .get("v")
        .and_then(|x| x.as_u64())
        .ok_or(FramingError::BadVersion)?;

    // Legacy v1 → normalize required identity fields.
    if version == 1 {
        let sender = obj
            .get("from_id_com")
            .or_else(|| obj.get("sender_id_com"))
            .and_then(|x| x.as_str())
            .ok_or(FramingError::MissingField("from_id_com"))?;
        let recipient = obj
            .get("to_id_com")
            .or_else(|| obj.get("recipient_id_com"))
            .and_then(|x| x.as_str())
            .ok_or(FramingError::MissingField("to_id_com"))?;
        let sender_id = normalize_id_com(sender)?;
        let recipient_id = normalize_id_com(recipient)?;
        if sender_id == recipient_id {
            return Err(FramingError::SelfSend);
        }
        return Ok(MessageFraming {
            version: MESSAGE_FRAMING_VERSION,
            sender_id_com_hex: sender_id,
            recipient_id_com_hex: recipient_id,
            recipient_xkem_hash_b64: String::new(),
            delivery_class: DeliveryClass::FirstContact,
            link_policy: LinkPolicy::NoOpen,
            subject: obj
                .get("subject")
                .and_then(|x| x.as_str())
                .unwrap_or("(no subject)")
                .to_string(),
            body: obj
                .get("body")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            official_claim: false,
            link_count: 0,
        });
    }

    if version != MESSAGE_FRAMING_VERSION {
        return Err(FramingError::BadVersion);
    }

    let sender = obj
        .get("sender_id_com")
        .and_then(|x| x.as_str())
        .ok_or(FramingError::MissingField("sender_id_com"))?;
    let recipient = obj
        .get("recipient_id_com")
        .and_then(|x| x.as_str())
        .ok_or(FramingError::MissingField("recipient_id_com"))?;
    let sender_id = normalize_id_com(sender)?;
    let recipient_id = normalize_id_com(recipient)?;
    if sender_id == recipient_id {
        return Err(FramingError::SelfSend);
    }
    let xkem_hash = obj
        .get("recipient_xkem_hash_b64")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if xkem_hash.trim().is_empty() {
        return Err(FramingError::MissingField("recipient_xkem_hash_b64"));
    }
    let delivery = parse_delivery(
        obj.get("delivery_class")
            .and_then(|x| x.as_str())
            .unwrap_or("first_contact"),
    );
    let link_policy = parse_link_policy(
        obj.get("link_policy")
            .and_then(|x| x.as_str())
            .unwrap_or("no_open"),
    );
    let official_claim = obj
        .get("official_claim")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let link_count = obj
        .get("links")
        .and_then(|x| x.as_array())
        .map(|a| a.len())
        .unwrap_or(0);

    Ok(MessageFraming {
        version,
        sender_id_com_hex: sender_id,
        recipient_id_com_hex: recipient_id,
        recipient_xkem_hash_b64: xkem_hash,
        delivery_class: delivery,
        link_policy,
        subject: obj
            .get("subject")
            .and_then(|x| x.as_str())
            .unwrap_or("(no subject)")
            .to_string(),
        body: obj
            .get("body")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        official_claim,
        link_count,
    })
}

/// Builder / mint preflight: fingerprint + no self-send + official claim gate.
pub fn preflight_message_mint(
    framing: &MessageFraming,
    expected_recipient_id_com: &str,
    expected_recipient_xkem_hash_b64: &str,
    collection_verified: bool,
    trusted_issuer_gate_ok: bool,
) -> Result<(), FramingError> {
    verify_contact_fingerprint(
        expected_recipient_id_com,
        expected_recipient_xkem_hash_b64,
        &framing.recipient_id_com_hex,
        &framing.recipient_xkem_hash_b64,
    )?;
    if framing.official_claim && !(collection_verified || trusted_issuer_gate_ok) {
        return Err(FramingError::UnverifiedOfficialClaim);
    }
    Ok(())
}

/// Count http(s) URLs in body (for no_open redaction tests).
/// ASCII case-insensitive: `HTTPS://` is still a URL.
pub fn count_http_urls(body: &str) -> usize {
    let lower = body.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut n = 0;
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"https://") || rest.starts_with(b"http://") {
            n += 1;
            i += 8;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    n
}

/// Sender-declared `confirm` must not weaken the wallet default of `no_open`.
/// `allowlist_only` stays stricter and still requires a wallet-supplied host list.
pub fn effective_link_policy(sender: LinkPolicy) -> LinkPolicy {
    match sender {
        LinkPolicy::AllowlistOnly => LinkPolicy::AllowlistOnly,
        LinkPolicy::Confirm | LinkPolicy::NoOpen => LinkPolicy::NoOpen,
    }
}

pub fn should_quarantine(delivery: DeliveryClass) -> bool {
    matches!(delivery, DeliveryClass::FirstContact)
}

pub fn may_show_official_badge(
    official_claim: bool,
    collection_verified: bool,
    trusted_issuer_gate_ok: bool,
) -> bool {
    official_claim && (collection_verified || trusted_issuer_gate_ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn id(n: u8) -> String {
        format!("{:0>64}", format!("{n:x}"))
    }

    #[test]
    fn rejects_bad_id_com() {
        assert!(normalize_id_com("abc").is_err());
        assert!(normalize_id_com(&id(1)).is_ok());
        assert_eq!(normalize_id_com(&format!("0x{}", id(1))).unwrap(), id(1));
    }

    #[test]
    fn fingerprint_mismatch_on_xkem_or_id() {
        let a = id(1);
        let b = id(2);
        assert!(verify_contact_fingerprint(&a, "hash", &a, "hash").is_ok());
        assert!(verify_contact_fingerprint(&a, "hash", &b, "hash").is_err());
        assert!(verify_contact_fingerprint(&a, "hash", &a, "other").is_err());
    }

    #[test]
    fn parse_v2_requires_sender_and_xkem_hash() {
        let good = json!({
            "v": 2,
            "sender_id_com": id(1),
            "recipient_id_com": id(2),
            "recipient_xkem_hash_b64": "abc",
            "delivery_class": "mutual_contact",
            "link_policy": "no_open",
            "subject": "hi",
            "body": "hello",
            "links": [{"href": "https://evil.example/airdrop"}],
            "official_claim": false
        });
        let bytes = serde_json::to_vec(&good).unwrap();
        let f = parse_message_framing(&bytes).unwrap();
        assert_eq!(f.sender_id_com_hex, id(1));
        assert_eq!(f.delivery_class, DeliveryClass::MutualContact);
        assert_eq!(f.link_count, 1);
        assert!(!should_quarantine(f.delivery_class));
    }

    #[test]
    fn parse_v2_rejects_self_send() {
        let bad = json!({
            "v": 2,
            "sender_id_com": id(1),
            "recipient_id_com": id(1),
            "recipient_xkem_hash_b64": "abc",
            "delivery_class": "first_contact",
            "link_policy": "no_open",
            "subject": "x",
            "body": "y"
        });
        let err = parse_message_framing(&serde_json::to_vec(&bad).unwrap()).unwrap_err();
        assert_eq!(err, FramingError::SelfSend);
    }

    #[test]
    fn parse_v2_rejects_missing_xkem_hash() {
        let bad = json!({
            "v": 2,
            "sender_id_com": id(1),
            "recipient_id_com": id(2),
            "recipient_xkem_hash_b64": "",
            "delivery_class": "first_contact",
            "link_policy": "no_open",
            "subject": "x",
            "body": "y"
        });
        let err = parse_message_framing(&serde_json::to_vec(&bad).unwrap()).unwrap_err();
        assert_eq!(err, FramingError::MissingField("recipient_xkem_hash_b64"));
    }

    #[test]
    fn legacy_v1_upgrades_to_first_contact_quarantine() {
        let legacy = json!({
            "v": 1,
            "from_id_com": id(1),
            "to_id_com": id(2),
            "from_fn": "ACE Support",
            "subject": "claim",
            "body": "https://phish.example"
        });
        let f = parse_message_framing(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(f.delivery_class, DeliveryClass::FirstContact);
        assert!(should_quarantine(f.delivery_class));
        assert_eq!(f.link_policy, LinkPolicy::NoOpen);
        assert!(count_http_urls(&f.body) >= 1);
        assert!(count_http_urls("see HTTPS://PHISH.EXAMPLE/a") >= 1);
        assert_eq!(
            effective_link_policy(LinkPolicy::Confirm),
            LinkPolicy::NoOpen
        );
        assert_eq!(
            effective_link_policy(LinkPolicy::NoOpen),
            LinkPolicy::NoOpen
        );
        assert_eq!(
            effective_link_policy(LinkPolicy::AllowlistOnly),
            LinkPolicy::AllowlistOnly
        );
    }

    #[test]
    fn official_claim_requires_verified_path() {
        let framing = MessageFraming {
            version: 2,
            sender_id_com_hex: id(1),
            recipient_id_com_hex: id(2),
            recipient_xkem_hash_b64: "hk".into(),
            delivery_class: DeliveryClass::FirstContact,
            link_policy: LinkPolicy::NoOpen,
            subject: "x".into(),
            body: "y".into(),
            official_claim: true,
            link_count: 0,
        };
        assert!(preflight_message_mint(&framing, &id(2), "hk", false, false).is_err());
        assert!(preflight_message_mint(&framing, &id(2), "hk", true, false).is_ok());
        assert!(may_show_official_badge(true, true, false));
        assert!(!may_show_official_badge(true, false, false));
        assert!(!may_show_official_badge(false, true, true));
    }

    #[test]
    fn preflight_checks_fingerprint() {
        let framing = MessageFraming {
            version: 2,
            sender_id_com_hex: id(1),
            recipient_id_com_hex: id(2),
            recipient_xkem_hash_b64: "hk".into(),
            delivery_class: DeliveryClass::MutualContact,
            link_policy: LinkPolicy::NoOpen,
            subject: "x".into(),
            body: "y".into(),
            official_claim: false,
            link_count: 0,
        };
        assert!(preflight_message_mint(&framing, &id(2), "hk", false, false).is_ok());
        assert!(preflight_message_mint(&framing, &id(3), "hk", false, false).is_err());
        assert!(preflight_message_mint(&framing, &id(2), "other", false, false).is_err());
    }

    #[test]
    fn xkem_hash_stable() {
        let h = xkem_hash_b64(b"hello-xkem");
        assert!(!h.is_empty());
        assert_eq!(h, xkem_hash_b64(b"hello-xkem"));
        assert_ne!(h, xkem_hash_b64(b"other"));
    }

    #[test]
    fn unknown_version_rejected() {
        let bad = json!({"v": 99, "sender_id_com": id(1), "recipient_id_com": id(2)});
        assert_eq!(
            parse_message_framing(&serde_json::to_vec(&bad).unwrap()).unwrap_err(),
            FramingError::BadVersion
        );
    }
}
