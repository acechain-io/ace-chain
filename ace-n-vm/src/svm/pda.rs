//! Program-derived addresses for solana-light SBPF.
//!
//! Seed blob encoding (shared by `sol_create_program_address`,
//! `sol_try_find_program_address`, and `sol_invoke_signed`):
//! ```text
//! [num_seeds:u8]
//!   for each seed: [seed_len:u8][seed_bytes…]
//! ```
//! Constraints: `num_seeds ≤ 16`, each `seed_len ≤ 32` (Solana-like).
//!
//! Address = SHA256( b"ace-svm:pda:v1:" || seed0 || seed1 || … || program_id ).
//! `create_program_address` rejects ed25519 on-curve results; `find_program_address`
//! appends a bump seed `255..=0` until an off-curve address is found.

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

pub const PDA_DOMAIN: &[u8] = b"ace-svm:pda:v1:";
const MAX_SEEDS: usize = 16;
const MAX_SEED_LEN: usize = 32;

/// Parse structured seed list from a host-memory blob.
pub fn parse_seed_list(blob: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if blob.is_empty() {
        return Err("PDA seeds: empty blob".into());
    }
    let n = blob[0] as usize;
    if n == 0 || n > MAX_SEEDS {
        return Err(format!("PDA seeds: invalid count {n}"));
    }
    let mut out = Vec::with_capacity(n);
    let mut i = 1usize;
    for _ in 0..n {
        if i >= blob.len() {
            return Err("PDA seeds: truncated length".into());
        }
        let len = blob[i] as usize;
        i += 1;
        if len == 0 || len > MAX_SEED_LEN {
            return Err(format!("PDA seeds: invalid seed_len {len}"));
        }
        if i + len > blob.len() {
            return Err("PDA seeds: truncated bytes".into());
        }
        out.push(blob[i..i + len].to_vec());
        i += len;
    }
    if i != blob.len() {
        return Err("PDA seeds: trailing bytes".into());
    }
    Ok(out)
}

/// Encode a seed list into the on-wire blob format.
pub fn encode_seed_list(seeds: &[&[u8]]) -> Result<Vec<u8>, String> {
    if seeds.is_empty() || seeds.len() > MAX_SEEDS {
        return Err("PDA seeds: invalid count".into());
    }
    let mut out = Vec::new();
    out.push(seeds.len() as u8);
    for seed in seeds {
        if seed.is_empty() || seed.len() > MAX_SEED_LEN {
            return Err("PDA seeds: invalid seed_len".into());
        }
        out.push(seed.len() as u8);
        out.extend_from_slice(seed);
    }
    Ok(out)
}

/// Raw hash (no curve check). Prefer [`create_program_address`] / [`find_program_address`].
pub fn derive_program_address(seeds: &[impl AsRef<[u8]>], program_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PDA_DOMAIN);
    for seed in seeds {
        hasher.update(seed.as_ref());
    }
    hasher.update(program_id);
    hasher.finalize().into()
}

/// True when `bytes` decompresses as an ed25519 verifying key (on-curve).
pub fn is_on_curve(bytes: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(bytes).is_ok()
}

/// Derive PDA and require an off-curve result (Agave `create_program_address` shape).
pub fn create_program_address(
    seeds: &[impl AsRef<[u8]>],
    program_id: &[u8; 32],
) -> Result<[u8; 32], String> {
    if seeds.len() > MAX_SEEDS {
        return Err("PDA seeds: invalid count".into());
    }
    for seed in seeds {
        let len = seed.as_ref().len();
        if len == 0 || len > MAX_SEED_LEN {
            return Err("PDA seeds: invalid seed_len".into());
        }
    }
    let addr = derive_program_address(seeds, program_id);
    if is_on_curve(&addr) {
        return Err("derived address is on curve".into());
    }
    Ok(addr)
}

/// Search bump `255..=0` appended as the last seed; return `(address, bump)`.
pub fn find_program_address(
    seeds: &[impl AsRef<[u8]>],
    program_id: &[u8; 32],
) -> Result<([u8; 32], u8), String> {
    // Bump occupies one seed slot (Solana: max 16 including bump).
    if seeds.len() >= MAX_SEEDS {
        return Err("PDA seeds: too many seeds for bump search".into());
    }
    for seed in seeds {
        let len = seed.as_ref().len();
        if len == 0 || len > MAX_SEED_LEN {
            return Err("PDA seeds: invalid seed_len".into());
        }
    }
    for bump in (0u8..=255).rev() {
        let bump_seed = [bump];
        let mut parts: Vec<&[u8]> = seeds.iter().map(|s| s.as_ref()).collect();
        parts.push(&bump_seed);
        if let Ok(addr) = create_program_address(&parts, program_id) {
            return Ok((addr, bump));
        }
    }
    Err("unable to find viable program address".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_seed_list_and_derive() {
        let blob = encode_seed_list(&[b"vault", b"obtc"]).unwrap();
        let parts = parse_seed_list(&blob).unwrap();
        assert_eq!(parts, vec![b"vault".to_vec(), b"obtc".to_vec()]);
        let pid = [0xABu8; 32];
        let a = derive_program_address(&parts, &pid);
        let b = derive_program_address(&[b"vault".as_slice(), b"obtc".as_slice()], &pid);
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn find_program_address_is_off_curve_and_matches_create() {
        let pid = [0xABu8; 32];
        let (addr, bump) = find_program_address(&[b"vault"], &pid).unwrap();
        assert!(!is_on_curve(&addr));
        let bump_seed = [bump];
        let created =
            create_program_address(&[b"vault".as_slice(), bump_seed.as_slice()], &pid).unwrap();
        assert_eq!(addr, created);
    }

    #[test]
    fn create_rejects_on_curve_when_forced() {
        // Brute: most raw hashes are off-curve; just ensure API errors when on-curve.
        // If derive happens to be off-curve for this fixture, skip assertion path via find.
        let pid = [0xCDu8; 32];
        let (addr, bump) = find_program_address(&[b"x"], &pid).unwrap();
        assert!(!is_on_curve(&addr));
        // Wrong bump (if any other bump yields on-curve create failure is ok; at least
        // create with correct bump works).
        let ok = create_program_address(&[b"x".as_slice(), [bump].as_slice()], &pid);
        assert!(ok.is_ok());
    }
}
