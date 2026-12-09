//! ACE PDA helpers (domain `ace-svm:pda:v1:`).

pub use ace_n_vm::svm::pda::{
    create_program_address, derive_program_address, encode_seed_list, find_program_address,
    parse_seed_list, PDA_DOMAIN,
};

/// Convenience: find PDA with string seeds (UTF-8 bytes) + optional bump seed list.
pub fn find_with_strings(
    seeds: &[&str],
    program_id: &[u8; 32],
) -> Result<([u8; 32], u8), String> {
    let owned: Vec<&[u8]> = seeds.iter().map(|s| s.as_bytes()).collect();
    find_program_address(&owned, program_id)
}

/// Hex helpers for CLI / JS interop.
pub fn find_hex(seeds: &[&str], program_id_hex: &str) -> Result<(String, u8), String> {
    let pid = parse_32(program_id_hex)?;
    let (addr, bump) = find_with_strings(seeds, &pid)?;
    Ok((hex::encode(addr), bump))
}

pub fn parse_32(hex_str: &str) -> Result<[u8; 32], String> {
    let raw = hex_str.trim().trim_start_matches("0x");
    let bytes = hex::decode(raw).map_err(|e| e.to_string())?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| "expected 32-byte hex".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::TOKEN_PROGRAM_ID;

    #[test]
    fn ace_domain_differs_from_solana_string() {
        assert_eq!(PDA_DOMAIN, b"ace-svm:pda:v1:");
        let (a, _) = find_program_address(&[b"vault"], &TOKEN_PROGRAM_ID).unwrap();
        // Same seeds under Solana domain would differ — spot-check non-zero.
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn find_hex_round_trips_string_seeds() {
        let pid = hex::encode(TOKEN_PROGRAM_ID);
        let (hex_addr, bump) = find_hex(&["vault", "oasset"], &pid).unwrap();
        let (addr, bump2) =
            find_with_strings(&["vault", "oasset"], &TOKEN_PROGRAM_ID).unwrap();
        assert_eq!(hex_addr, hex::encode(addr));
        assert_eq!(bump, bump2);
    }

    #[test]
    fn parse_32_accepts_0x_prefix_and_rejects_wrong_len() {
        let ok = parse_32(&format!("0x{}", hex::encode(TOKEN_PROGRAM_ID))).unwrap();
        assert_eq!(ok, TOKEN_PROGRAM_ID);
        assert!(parse_32("deadbeef").is_err());
        assert!(parse_32("zz").is_err());
    }
}
