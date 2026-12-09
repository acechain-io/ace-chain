//! Legacy-behaviour snapshot for the external chain registry work.
//!
//! It records, for the seven built-in chains and every legacy `ExternalAsset` variant, the values the rest of the
//! system depends on: labels, mint ids, serialized bytes, tag bytes, address-length rules and Phase B digests.
//! The golden file was generated from the code BEFORE the registry change and must never be regenerated to make a
//! failing change pass: a difference means existing state, signatures or asset ids would change.
//!
//! Regenerate (only for an intentional, reviewed change): `ACE_WRITE_CHAIN_GOLDEN=1 cargo test -p ace-defi chain_compat`.

use crate::phase_b_accumulator::{destination_domain_by_name, phase_b_destination};
use crate::phase_b_egress::{
    is_tron_l2_destination, is_word32_l2_destination, phase_b_header_digest_for_destination,
    word32_statement_domain_str,
};
use crate::runtime::encode_asset;
use crate::types::{native_decimals, wrapped_mint_id, ExternalAsset, ExternalChain};
use crate::withdraw::validate_external_destination;

const GOLDEN_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/chain_registry_compat.golden");

fn legacy_assets() -> Vec<(&'static str, ExternalAsset)> {
    vec![
        ("native-ethereum", ExternalAsset::Native(ExternalChain::Ethereum)),
        ("native-solana", ExternalAsset::Native(ExternalChain::Solana)),
        ("native-bitcoin", ExternalAsset::Native(ExternalChain::Bitcoin)),
        ("native-tron", ExternalAsset::Native(ExternalChain::Tron)),
        ("native-bsc", ExternalAsset::Native(ExternalChain::Bsc)),
        ("native-base", ExternalAsset::Native(ExternalChain::Base)),
        ("native-aptos", ExternalAsset::Native(ExternalChain::Aptos)),
        ("erc20", ExternalAsset::Erc20([0x11; 20])),
        ("bep20", ExternalAsset::Bep20([0x22; 20])),
        ("spl", ExternalAsset::SplToken([0x33; 32])),
        ("trc20", ExternalAsset::Trc20([0x44; 20])),
        ("aptosfa", ExternalAsset::AptosFa([0x55; 32])),
    ]
}

/// The external decimals each legacy asset gets today (the match arms duplicated in `bridge.rs`).
fn legacy_decimals(asset: &ExternalAsset) -> u8 {
    match asset {
        ExternalAsset::Native(ExternalChain::Ethereum)
        | ExternalAsset::Native(ExternalChain::Base)
        | ExternalAsset::Erc20(_) => 18,
        ExternalAsset::Native(ExternalChain::Bsc) | ExternalAsset::Bep20(_) => 18,
        ExternalAsset::Native(ExternalChain::Solana) | ExternalAsset::SplToken(_) => 9,
        ExternalAsset::Native(ExternalChain::Tron) | ExternalAsset::Trc20(_) => 6,
        ExternalAsset::Native(ExternalChain::Bitcoin) => 8,
        ExternalAsset::Native(ExternalChain::Aptos) | ExternalAsset::AptosFa(_) => 8,
        other => unreachable!("not a legacy asset: {other:?}"),
    }
}

fn snapshot() -> String {
    let state = ace_model::state_tree::StateTree::new();
    let mut out = String::new();
    let line = |out: &mut String, text: String| {
        out.push_str(&text);
        out.push('\n');
    };

    line(&mut out, "# assets: name | label | mint id | bincode | tag bytes | chain | decimals".into());
    for (name, asset) in legacy_assets() {
        line(
            &mut out,
            format!(
                "{name} | {} | {} | {} | {} | {} | {}",
                hex::encode(asset.label()),
                hex::encode(wrapped_mint_id(&asset).as_bytes()),
                hex::encode(bincode::serialize(&asset).unwrap()),
                hex::encode(encode_asset(&asset)),
                asset.chain().builtin_name().unwrap(),
                legacy_decimals(&asset),
            ),
        );
    }

    line(&mut out, "# chains: id | name | native decimals | bincode".into());
    for chain in ExternalChain::all() {
        line(
            &mut out,
            format!(
                "{} | {} | {} | {}",
                chain.id().0,
                chain.builtin_name().unwrap(),
                native_decimals(*chain),
                hex::encode(bincode::serialize(chain).unwrap()),
            ),
        );
    }

    line(&mut out, "# destination length rules: asset | length -> accepted (0, 19, 20, 21, 31, 32, 33)".into());
    for (name, asset) in legacy_assets() {
        let accepted: Vec<String> = [0usize, 19, 20, 21, 31, 32, 33]
            .iter()
            .map(|len| {
                let ok = validate_external_destination(&state, &asset, &vec![0xAB; *len]).is_ok();
                format!("{len}:{}", u8::from(ok))
            })
            .collect();
        line(&mut out, format!("{name} | {}", accepted.join(" ")));
    }
    // A real P2WPKH script is the only Bitcoin shape that is accepted.
    let mut p2wpkh = vec![0x00, 0x14];
    p2wpkh.extend_from_slice(&[0xCD; 20]);
    line(
        &mut out,
        format!(
            "bitcoin p2wpkh script | {}",
            u8::from(validate_external_destination(&state, &ExternalAsset::Native(ExternalChain::Bitcoin), &p2wpkh).is_ok())
        ),
    );

    line(&mut out, "# phase b destination: asset | chain | domain | token".into());
    for (name, asset) in legacy_assets() {
        match phase_b_destination(&asset) {
            Some(d) => line(
                &mut out,
                format!("{name} | {} | {} | {}", d.chain.builtin_name().unwrap(), hex::encode(d.domain), hex::encode(d.token)),
            ),
            None => line(&mut out, format!("{name} | none")),
        }
    }

    line(&mut out, "# phase b domains: chain | domain | evm tron word32 | statement tag | header digest".into());
    for chain in ExternalChain::all() {
        let domain = destination_domain_by_name(chain.builtin_name().unwrap()).expect("built-in chain has a domain");
        let digest = phase_b_header_digest_for_destination(
            122_766, &domain, 1, 2, &[3u8; 32], &[4u8; 32], &[5u8; 32], &[6u8; 32],
            &crate::phase_b_egress::PhaseBVaultBinding::default(),
        );
        line(
            &mut out,
            format!(
                "{} | {} | {}{}{} | {} | {}",
                chain.builtin_name().unwrap(),
                hex::encode(domain),
                u8::from(crate::phase_b_egress::is_evm_l2_destination(&domain)),
                u8::from(is_tron_l2_destination(&domain)),
                u8::from(is_word32_l2_destination(&domain)),
                word32_statement_domain_str(chain.builtin_name().unwrap()).map(hex::encode).unwrap_or_else(|| "-".into()),
                hex::encode(digest),
            ),
        );
    }
    line(&mut out, format!("unknown name has no domain | {}", destination_domain_by_name("not-a-chain").is_none()));
    out
}

#[test]
fn legacy_chain_behaviour_is_unchanged() {
    let actual = snapshot();
    if std::env::var("ACE_WRITE_CHAIN_GOLDEN").is_ok() {
        std::fs::write(GOLDEN_PATH, &actual).expect("write golden");
        return;
    }
    let expected = std::fs::read_to_string(GOLDEN_PATH).expect("golden file");
    assert_eq!(actual, expected, "legacy external-chain behaviour changed; see the module docs before touching the golden file");
}
