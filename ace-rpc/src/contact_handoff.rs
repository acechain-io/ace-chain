//! Ephemeral one-time contact-card handoff packages (testnet bootstrap).
//!
//! Alice uploads an AES-GCM ciphertext blob; Bob fetches once with the token
//! from a QR stub that also carries the handoff key (not stored here).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rand::RngCore;

use crate::client_ip;

const MAX_CIPHERTEXT_BYTES: usize = 256 * 1024;
const DEFAULT_TTL_SECS: u64 = 15 * 60;
const MAX_TTL_SECS: u64 = 60 * 60;
const MAX_ENTRIES: usize = 256;
const MAX_STORE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTENT_TYPE_BYTES: usize = 128;
const MAX_ENTRIES_PER_IP: usize = 8;
const MAX_BYTES_PER_IP: usize = 512 * 1024;

#[derive(Clone)]
struct HandoffEntry {
    ciphertext: Vec<u8>,
    content_type: String,
    expires_unix: u64,
    source_ip: IpAddr,
}

static STORE: OnceLock<Mutex<HashMap<String, HandoffEntry>>> = OnceLock::new();

fn store() -> &'static Mutex<HashMap<String, HandoffEntry>> {
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn purge_expired(map: &mut HashMap<String, HandoffEntry>, now: u64) {
    map.retain(|_, e| e.expires_unix > now);
}

fn stored_bytes(map: &HashMap<String, HandoffEntry>) -> usize {
    map.values()
        .map(|entry| entry.ciphertext.len() + entry.content_type.len())
        .sum()
}

fn entry_bytes(ciphertext_len: usize, content_type: &str) -> usize {
    ciphertext_len + content_type.len()
}

fn ip_usage(map: &HashMap<String, HandoffEntry>, ip: IpAddr) -> (usize, usize) {
    let mut count = 0;
    let mut bytes = 0;
    for entry in map.values() {
        if entry.source_ip == ip {
            count += 1;
            bytes += entry.ciphertext.len() + entry.content_type.len();
        }
    }
    (count, bytes)
}

fn evict_earliest_matching(
    map: &mut HashMap<String, HandoffEntry>,
    mut predicate: impl FnMut(&HandoffEntry) -> bool,
) -> bool {
    let victim = map
        .iter()
        .filter(|(_, entry)| predicate(entry))
        .min_by_key(|(_, entry)| entry.expires_unix)
        .map(|(token, _)| token.clone());
    if let Some(token) = victim {
        map.remove(&token);
        true
    } else {
        false
    }
}

/// Make room for `need_bytes` / one new entry. Prefer the caller's own
/// earliest-expiry items, then the earliest expiry of the source holding the
/// most entries: evicting the global earliest let a few sources with long TTLs
/// push out everyone else's short-lived entries.
fn make_room(
    map: &mut HashMap<String, HandoffEntry>,
    ip: IpAddr,
    need_bytes: usize,
) -> Result<(), String> {
    let (mut ip_count, mut ip_bytes) = ip_usage(map, ip);
    while ip_count >= MAX_ENTRIES_PER_IP || ip_bytes.saturating_add(need_bytes) > MAX_BYTES_PER_IP {
        if !evict_earliest_matching(map, |entry| entry.source_ip == ip) {
            return Err("per-ip handoff quota exceeded".into());
        }
        let usage = ip_usage(map, ip);
        ip_count = usage.0;
        ip_bytes = usage.1;
    }

    while map.len() >= MAX_ENTRIES
        || stored_bytes(map).saturating_add(need_bytes) > MAX_STORE_BYTES
    {
        let mut counts = HashMap::<IpAddr, usize>::new();
        for entry in map.values() {
            *counts.entry(entry.source_ip).or_default() += 1;
        }
        let Some((largest, _)) = counts.into_iter().max_by_key(|(_, count)| *count) else {
            return Err("handoff store full".into());
        };
        if !evict_earliest_matching(map, |entry| entry.source_ip == largest) {
            return Err("handoff store full".into());
        }
    }
    Ok(())
}

pub fn put_handoff(
    ciphertext: Vec<u8>,
    content_type: String,
    ttl_secs: Option<u64>,
) -> Result<(String, u64), String> {
    if ciphertext.is_empty() {
        return Err("ciphertext is empty".into());
    }
    if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(format!("ciphertext exceeds {MAX_CIPHERTEXT_BYTES} bytes"));
    }
    if content_type.len() > MAX_CONTENT_TYPE_BYTES {
        return Err("content_type too long".into());
    }
    let ttl = ttl_secs.unwrap_or(DEFAULT_TTL_SECS).clamp(30, MAX_TTL_SECS);
    let now = now_unix();
    let expires_unix = now.saturating_add(ttl);
    let source_ip = crate::server::ip_bucket_key(
        client_ip::current().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    let need_bytes = entry_bytes(ciphertext.len(), &content_type);

    let mut token_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    let token = hex::encode(token_bytes);

    let mut map = store().lock();
    purge_expired(&mut map, now);
    make_room(&mut map, source_ip, need_bytes)?;
    map.insert(
        token.clone(),
        HandoffEntry {
            ciphertext,
            content_type,
            expires_unix,
            source_ip,
        },
    );
    Ok((token, expires_unix))
}

pub fn take_handoff(token: &str) -> Result<(Vec<u8>, String), String> {
    let token = token.trim().to_ascii_lowercase();
    if token.len() != 32 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid handoff token".into());
    }
    let now = now_unix();
    let mut map = store().lock();
    purge_expired(&mut map, now);
    let entry = map
        .remove(&token)
        .ok_or("handoff not found or already used")?;
    if entry.expires_unix <= now {
        return Err("handoff expired".into());
    }
    Ok((entry.ciphertext, entry.content_type))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_take_once() {
        let (token, _) = put_handoff(b"cipher".to_vec(), "contact".into(), Some(60)).unwrap();
        let (ct, kind) = take_handoff(&token).unwrap();
        assert_eq!(ct, b"cipher");
        assert_eq!(kind, "contact");
        assert!(take_handoff(&token).is_err());
    }

    #[test]
    fn full_store_evicts_earliest_expiry_instead_of_failing_closed() {
        let mut map = HashMap::new();
        for i in 0..MAX_ENTRIES {
            map.insert(
                i.to_string(),
                HandoffEntry {
                    ciphertext: vec![1],
                    content_type: String::new(),
                    expires_unix: 100 + i as u64,
                    source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                },
            );
        }
        make_room(&mut map, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 1).unwrap();
        assert!(map.len() < MAX_ENTRIES);
        assert!(!map.contains_key("0"));
    }

    /// A full store evicts from the source holding the most entries, not the
    /// earliest expiry overall.
    #[test]
    fn full_store_evicts_from_the_largest_source() {
        let mut map = HashMap::new();
        let user = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        map.insert(
            "user".into(),
            HandoffEntry {
                ciphertext: vec![1],
                content_type: String::new(),
                expires_unix: 10,
                source_ip: user,
            },
        );
        for i in 0..MAX_ENTRIES - 1 {
            let source = IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i / MAX_ENTRIES_PER_IP) as u8));
            map.insert(
                format!("a{i}"),
                HandoffEntry {
                    ciphertext: vec![1],
                    content_type: String::new(),
                    expires_unix: 3_600 + i as u64,
                    source_ip: source,
                },
            );
        }
        make_room(&mut map, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)), 1).unwrap();
        assert!(map.contains_key("user"));
    }

    #[test]
    fn per_ip_quota_does_not_evict_other_callers() {
        let mut map = HashMap::new();
        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        map.insert(
            "other".into(),
            HandoffEntry {
                ciphertext: vec![9],
                content_type: String::new(),
                expires_unix: 50,
                source_ip: other,
            },
        );
        for i in 0..MAX_ENTRIES_PER_IP {
            map.insert(
                format!("a{i}"),
                HandoffEntry {
                    ciphertext: vec![1; 8],
                    content_type: String::new(),
                    expires_unix: 200 + i as u64,
                    source_ip: attacker,
                },
            );
        }
        make_room(&mut map, attacker, 8).unwrap();
        assert!(map.contains_key("other"));
        assert_eq!(ip_usage(&map, attacker).0, MAX_ENTRIES_PER_IP - 1);
    }
}
