//! Exercise the public ceremony generator through the node's real genesis initializer.
use ace_defi::bitcoin::{bridge_controls, BitcoinLightClient, BitcoinNetwork};
use ace_node::genesis::{genesis_state_root, initialize_genesis, parse_enabled_vm_surfaces, GenesisConfig};
use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm};
use serde_json::json;
use std::{fs, path::Path, process::Command};

#[test]
fn generated_mainnet_profile_initializes_with_closed_value_gates() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path();
    // Validator `i`: ML-DSA-44 consensus key from seed [0x40 + i; 32] and ACE-GF identity root
    // [0x80 + i; 32] for its period-0 ML-KEM key.
    let signing_key = |i: u8| LocalSigningKey::from_seed(&[0x40 + i; 32], SignatureAlgorithm::MlDsa44).unwrap();
    let write_public = |kem: &dyn Fn(u8) -> (String, String)| {
        let validators = (1..=4).map(|i: u8| {
            let (kem_ek, kem_signature) = kem(i);
            json!({
                "name": format!("validator-{i}"),
                "id_com": hex::encode([i; 32]),
                "auth_pubkey": hex::encode([i + 4; 32]),
                "signing_pubkey": hex::encode(signing_key(i).public_key().bytes),
                "kem_ek": kem_ek,
                "kem_signature": kem_signature,
                "phase_b_attestor": format!("0x{}", hex::encode([i; 20])),
                "phase_b_tron_attestor": format!("0x{}", hex::encode([i + 4; 20])),
                "phase_b_aptos_attestor": hex::encode([i + 8; 32]),
            })
        }).collect::<Vec<_>>();
        let public = json!({
            "validators": validators,
            "hfi_claim_relay": {"id_com": "af".repeat(32), "auth_pubkey": "ab".repeat(32)},
            "hfi_claim_salt": "bc".repeat(32), "hfi_identifier_issuer_pubkey": "cd".repeat(32),
            "base_relayer": {"relayer_pubkey": "21".repeat(32)},
            "tron_relayer": {"relayer_pubkey": "22".repeat(32)},
            "aptos_relayer": {"relayer_pubkey": "23".repeat(32)},
        });
        fs::write(input.join("public.json"), public.to_string()).unwrap();
    };
    fs::write(input.join("founder.json"), json!({
        "id_com": "fe".repeat(32), "auth_pubkey": "ef".repeat(32)
    }).to_string()).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/build-mainnet-genesis.py");
    let build = || {
        let output = Command::new("python3").arg(&script).current_dir(input).args([
            "--public", "public.json", "--founder", "founder.json", "--out-dir", ".",
            "--genesis-time-ms", "1", "--founder-balance", "100000000000",
        ]).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        serde_json::from_slice::<GenesisConfig>(&fs::read(input.join("genesis.json")).unwrap()).unwrap()
    };
    // The ceremony builds once to learn the genesis hash, which the KEM keys do not affect,
    // then each validator signs its period-0 key over it and the genesis is built again.
    write_public(&|_| ("00".repeat(ace_te::EK_LEN), "00".repeat(2420)));
    let first = build();
    let genesis_hash = genesis_state_root(&first).unwrap();
    write_public(&|i| {
        let (ek, _) = ace_te::derive_member_keypair(&[0x80 + i; 32], &genesis_hash, first.chain_id, 0);
        let message = ace_te::kem_register_signing_message(&genesis_hash, first.chain_id, 0, &[i; 32], &ek);
        (hex::encode(ek), hex::encode(signing_key(i).sign(&message).bytes))
    });
    let config = build();
    assert_eq!(genesis_state_root(&config).unwrap(), genesis_hash);
    let (state, _, _, _) = initialize_genesis(&config).unwrap();
    let shard = state.default_shard();
    assert_eq!(parse_enabled_vm_surfaces(&config).unwrap().unwrap().len(), 6);
    assert!(config.validators.iter().all(|v| v.capabilities.btc_payments));
    assert_eq!(config.private_note_v9_activation_slot, Some(0));
    assert!(!ace_engine::private_note::private_note_controls(shard).unwrap().enabled);
    assert_eq!(BitcoinLightClient::config(shard).unwrap().unwrap().network, BitcoinNetwork::Mainnet);
    let controls = bridge_controls(shard).unwrap().unwrap();
    assert_eq!(controls.authority.0, [0xfe; 32]);
    assert!(controls.deposit_paused && controls.withdraw_requests_paused && controls.signing_paused);
    assert_eq!(controls.tvl_cap_sats, 0);
    let product = ace_defi::obtc_product_view(shard).unwrap();
    assert_eq!(product.canonical.symbol, "oBTC");
    assert_eq!((product.supply, product.mint_supply), (0, 0));
    assert_eq!(config.ace_defi_approved_relayers.len(), 3);
    let aptos = ace_defi::DestinationRegistry::get(shard, "aptos").unwrap().unwrap();
    assert_eq!(aptos.sig_scheme, ace_defi::destination::SIG_SCHEME_ED25519);
    assert!(aptos.deposit_tree);
    for chain in ["base", "tron", "aptos"] {
        assert!(input.join(format!("phase-b-committee.{chain}.json")).exists());
    }
}
