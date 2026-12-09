//! Print deterministic testnet ace-defi-relayer Ed25519 keys (chain-id derived).
//!
//!   cargo run -p ace-node --example print_testnet_relayer -- 122766

use ace_node::genesis::derive_testnet_relayer_seed;
use ed25519_dalek::SigningKey;

fn main() {
    let chain_id: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(122766);
    let seed = derive_testnet_relayer_seed(chain_id);
    let sk = SigningKey::from_bytes(&seed);
    println!("chain_id={chain_id}");
    println!("relayer_seed_hex={}", hex::encode(seed));
    println!("relayer_pubkey_hex={}", hex::encode(sk.verifying_key().as_bytes()));
}
