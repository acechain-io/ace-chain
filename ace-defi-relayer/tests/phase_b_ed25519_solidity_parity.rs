//! Cross-language parity fixture for Phase B Ed25519 proof-verified egress.
//!
//! Regenerate after an intentional encoding change:
//!
//! ```console
//! ACE_WRITE_PHASE_B_ED25519_FIXTURE=1 cargo test -p ace-defi-relayer --test phase_b_ed25519_solidity_parity
//! ```

use ace_defi::phase_b_ed25519::{ed25519_pubkey_of, sign_ed25519_attestation};
use ace_defi::phase_b_egress::{
    phase_b_attestation_digest, phase_b_destination_domain, phase_b_header_digest,
    phase_b_withdrawal_leaf,
};
use ace_defi_relayer::phase_b::{evm_vault_id, PhaseBRelease};
use ace_defi_relayer::phase_b_ed25519::{sign_release_with_keys, PhaseBEd25519AttestingKey};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tiny_keccak::{Hasher, Keccak};

const ACE_CHAIN_ID: u64 = 7;
const ACE_HEIGHT: u64 = 4_242;
const EPOCH: u64 = 3;
const AMOUNT: u128 = 1_500_000;
const DESTINATION: &str = "ethereum";
const STAKE: u128 = 25;
const ACE_GENESIS_HASH: [u8; 32] = [0x61; 32];
const ACE_TIMESTAMP_MS: u64 = 1_700_000_000_000;
/// Hardhat's chain id, and the vault the Solidity suite deploys first from its fixed parity deployer: the statement
/// binds that vault instance.
const VAULT_CHAIN_ID: u64 = 31_337;
const VAULT_ADDRESS: [u8; 20] = [
    0x90, 0x6F, 0xD9, 0xF3, 0x53, 0x1A, 0x63, 0x3F, 0xAB, 0xB7, 0xfc, 0x31, 0x32, 0x3d, 0x26, 0x24, 0x47, 0xDF,
    0x3b, 0x12,
];

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn hex32(value: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(value))
}

fn hex20(value: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(value))
}

fn committee_keys() -> Vec<PhaseBEd25519AttestingKey> {
    (1u8..=4)
        .map(|seed| PhaseBEd25519AttestingKey {
            ace_id: [0xA0 + seed; 32],
            signing_key: SigningKey::from_bytes(&[seed; 32]),
        })
        .collect()
}

fn tree_levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().expect("non-empty").len() > 1 {
        let current = levels.last().expect("non-empty");
        let next: Vec<[u8; 32]> = current
            .chunks(2)
            .map(|pair| {
                let right = pair.get(1).unwrap_or(&pair[0]);
                let mut buffer = [0u8; 64];
                buffer[..32].copy_from_slice(&pair[0]);
                buffer[32..].copy_from_slice(right);
                keccak(&buffer)
            })
            .collect();
        levels.push(next);
    }
    levels
}

fn merkle_proof(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let levels = tree_levels(leaves);
    let mut position = index;
    let mut proof = Vec::new();
    for level in levels.iter().take(levels.len() - 1) {
        let sibling = if position % 2 == 0 {
            *level.get(position + 1).unwrap_or(&level[position])
        } else {
            level[position - 1]
        };
        proof.push(sibling);
        position /= 2;
    }
    proof
}

struct Scenario {
    fixture: Value,
    release: PhaseBRelease,
}

fn build_scenario() -> Scenario {
    let token = [0x22u8; 20];
    let recipients: Vec<[u8; 20]> = (1u8..=4).map(|index| [0x30 + index; 20]).collect();
    let withdrawal_ids: Vec<[u8; 32]> = (1u8..=4).map(|index| [0x40 + index; 32]).collect();

    let leaves: Vec<[u8; 32]> = withdrawal_ids
        .iter()
        .zip(&recipients)
        .map(|(id, recipient)| phase_b_withdrawal_leaf(id, &token, recipient, AMOUNT))
        .collect();
    let levels = tree_levels(&leaves);
    let withdrawals_root = levels.last().expect("non-empty")[0];

    let released_index = 2usize;
    let proof = merkle_proof(&leaves, released_index);
    let block_hash = [0x51u8; 32];
    let state_root = [0x52u8; 32];

    let release = PhaseBRelease {
        ace_chain_id: ACE_CHAIN_ID,
        destination_domain: phase_b_destination_domain(DESTINATION),
        epoch: EPOCH,
        withdrawal_id: withdrawal_ids[released_index],
        token,
        recipient: recipients[released_index],
        amount: AMOUNT,
        ace_height: ACE_HEIGHT,
        ace_block_hash: block_hash,
        ace_state_root: state_root,
        withdrawals_root,
        deposits_root: [0; 32],
        binding: ace_defi::PhaseBVaultBinding {
            ace_genesis_hash: ACE_GENESIS_HASH,
            vault_id: evm_vault_id(VAULT_CHAIN_ID, &VAULT_ADDRESS),
            ace_timestamp_ms: ACE_TIMESTAMP_MS,
        },
        proof: proof.clone(),
        proof_index: released_index as u64,
    };
    release
        .validate()
        .expect("the scenario release must be internally consistent");

    let keys = committee_keys();
    let attestations = sign_release_with_keys(&keys, &release).expect("signing cannot fail");
    let header_digest = release.header_digest();

    let mut validators: Vec<Value> = keys
        .iter()
        .map(|key| {
            json!({
                "aceId": hex32(&key.ace_id),
                "ed25519Pubkey": hex32(&ed25519_pubkey_of(&key.signing_key)),
                "stake": STAKE.to_string(),
            })
        })
        .collect();
    validators.sort_by_key(|value| value["aceId"].as_str().expect("hex string").to_owned());

    let fixture = json!({
        "_comment": "Generated by ace-defi-relayer/tests/phase_b_ed25519_solidity_parity.rs. \
                     Do not edit by hand; regenerate with ACE_WRITE_PHASE_B_ED25519_FIXTURE=1.",
        "aceChainId": ACE_CHAIN_ID,
        "aceGenesisHash": hex32(&ACE_GENESIS_HASH),
        "vaultId": hex32(&release.binding.vault_id),
        "aceTimestampMs": ACE_TIMESTAMP_MS,
        "destination": DESTINATION,
        "destinationDomain": hex32(&phase_b_destination_domain(DESTINATION)),
        "epoch": EPOCH,
        "quorumThresholdBps": 6667,
        "validators": validators,
        "height": ACE_HEIGHT,
        "blockHash": hex32(&block_hash),
        "stateRoot": hex32(&state_root),
        "withdrawalsRoot": hex32(&withdrawals_root),
        "headerDigest": hex32(&header_digest),
        "token": hex20(&token),
        "amount": AMOUNT.to_string(),
        "leaves": leaves.iter().map(hex32).collect::<Vec<_>>(),
        "withdrawals": withdrawal_ids
            .iter()
            .zip(&recipients)
            .map(|(id, recipient)| json!({
                "withdrawalId": hex32(id),
                "recipient": hex20(recipient),
            }))
            .collect::<Vec<_>>(),
        "release": {
            "index": released_index,
            "withdrawalId": hex32(&withdrawal_ids[released_index]),
            "recipient": hex20(&recipients[released_index]),
            "leaf": hex32(&release.leaf()),
            "proof": proof.iter().map(hex32).collect::<Vec<_>>(),
            "attestations": attestations
                .iter()
                .map(|attestation| json!({
                    "voter": hex32(&attestation.voter),
                    "attestationDigest": hex32(&phase_b_attestation_digest(
                        &header_digest,
                        &attestation.voter,
                    )),
                    "signature": format!("0x{}", hex::encode(attestation.signature)),
                }))
                .collect::<Vec<_>>(),
        },
    });

    Scenario { fixture, release }
}

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ace-defi-contracts/ethereum/test/fixtures/phase_b_ed25519_parity.json")
}

#[test]
fn committed_fixture_matches_the_rust_encoders() {
    let scenario = build_scenario();
    let serialized = format!(
        "{}\n",
        serde_json::to_string_pretty(&scenario.fixture).expect("fixture serializes")
    );
    let path = fixture_path();

    if std::env::var("ACE_WRITE_PHASE_B_ED25519_FIXTURE").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().expect("fixture has a parent"))
            .expect("fixture directory is writable");
        std::fs::write(&path, &serialized).expect("fixture is writable");
        return;
    }

    let committed = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "missing Phase B Ed25519 parity fixture at {}: {error}. \
             Regenerate with ACE_WRITE_PHASE_B_ED25519_FIXTURE=1.",
            path.display()
        )
    });
    assert_eq!(
        committed, serialized,
        "Phase B Ed25519 encoding changed without regenerating the Solidity parity fixture"
    );
}

#[test]
fn fixture_attestations_verify_against_the_committed_validator_set() {
    let scenario = build_scenario();
    let header = scenario.release.header_digest();
    let attestations = scenario.fixture["release"]["attestations"]
        .as_array()
        .expect("attestations are an array")
        .clone();
    let validators = scenario.fixture["validators"]
        .as_array()
        .expect("validators are an array")
        .clone();

    let mut previous = String::new();
    for attestation in attestations {
        let voter = attestation["voter"].as_str().expect("hex string");
        let signature: [u8; 64] = hex::decode(
            attestation["signature"]
                .as_str()
                .expect("hex string")
                .trim_start_matches("0x"),
        )
        .expect("valid hex")
        .try_into()
        .expect("64-byte signature");

        let voter_bytes: [u8; 32] = hex::decode(voter.trim_start_matches("0x"))
            .expect("valid hex")
            .try_into()
            .expect("32-byte voter");

        let validator = validators
            .iter()
            .find(|value| value["aceId"].as_str() == Some(voter))
            .expect("voter is on the committee");
        let pubkey_hex = validator["ed25519Pubkey"].as_str().expect("hex string");
        let pubkey: [u8; 32] = hex::decode(pubkey_hex.trim_start_matches("0x"))
            .expect("valid hex")
            .try_into()
            .expect("32-byte pubkey");

        ace_defi::verify_ed25519_attestation(&pubkey, &header, &voter_bytes, &signature)
            .expect("attestation verifies against the registered Ed25519 key");
        assert!(voter > previous.as_str(), "attestations ascend by voter id");
        previous = voter.to_string();
    }
}

#[test]
fn signing_matches_the_attestation_digest_helper() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let voter = [0xA1; 32];
    let header = phase_b_header_digest(
        ACE_CHAIN_ID,
        &phase_b_destination_domain(DESTINATION),
        EPOCH,
        ACE_HEIGHT,
        &[0x51; 32],
        &[0x52; 32],
        &[0x53; 32],
        &ace_defi::PhaseBVaultBinding::default(),
    );
    let sig = sign_ed25519_attestation(&key, &header, &voter);
    ace_defi::verify_ed25519_attestation(&ed25519_pubkey_of(&key), &header, &voter, &sig)
        .expect("round trip");
}
