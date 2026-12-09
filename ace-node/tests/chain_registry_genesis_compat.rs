//! Freezes what initializing the production testnet genesis produces, so the external chain registry change
//! can be shown not to move the state root, the
//! genesis hash or any canonical asset mapping. Regenerate only for an intentional, reviewed change:
//! `ACE_WRITE_CHAIN_GOLDEN=1 cargo test -p ace-node --test chain_registry_genesis_compat`.

use ace_node::genesis::{initialize_genesis, GenesisConfig};

const GENESIS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../networks/testnet/genesis.json");
const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/chain_registry_genesis.golden");

fn snapshot() -> String {
    let config: GenesisConfig = serde_json::from_slice(&std::fs::read(GENESIS).expect("genesis file")).expect("parse genesis");
    let (state, _store, genesis_hash, _time) = initialize_genesis(&config).expect("initialize genesis");
    let mut out = String::new();
    out.push_str(&format!("genesis hash | {}\n", hex::encode(genesis_hash)));
    out.push_str(&format!("state root | {}\n", hex::encode(state.compute_root())));
    out.push_str(&format!("canonical assets | {}\n", config.canonical_assets.len()));
    for asset in &config.canonical_assets {
        for mapping in &asset.mappings {
            out.push_str(&format!(
                "{} | {} | {} | {} | {}\n",
                asset.symbol, mapping.chain, mapping.kind, mapping.address, mapping.external_decimals
            ));
        }
    }
    out
}

#[test]
fn production_genesis_state_is_unchanged() {
    let actual = snapshot();
    if std::env::var("ACE_WRITE_CHAIN_GOLDEN").is_ok() {
        std::fs::write(GOLDEN, &actual).expect("write golden");
        return;
    }
    let expected = std::fs::read_to_string(GOLDEN).expect("golden file");
    assert_eq!(actual, expected, "initializing the production genesis no longer gives the frozen state");
}
