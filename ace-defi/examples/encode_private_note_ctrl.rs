//! Encode the founder's private-note control payloads (`OP_PRIVATE_NOTE_CTRL`, 0x62).
//!
//! Prints one lowercase hex payload on stdout and the fields the engine decodes from it on stderr. The founder
//! signs and submits it with `examples/private-note/mainnet_private_note_controls.mjs`; this binary holds no key.
//!
//!   encode_private_note_ctrl set-controls --nonce 7 --enabled false \
//!       --shield-paused true --transfer-paused true --unshield-paused true
//!   encode_private_note_ctrl schedule-vk --nonce 8 --slot 1200000 [--circuit <64 hex>]
//!   encode_private_note_ctrl admit-native-ace --nonce 9 --admitted true
//!
//! `set-controls` (sub-op 0x01) writes all four switches: `0x62 || 0x01 || nonce(8 LE) || enabled || shield_paused
//! || transfer_paused || unshield_paused`. `schedule-vk` (sub-op 0x04) schedules the circuit rotation:
//! `0x62 || 0x04 || nonce(8 LE) || circuit_id(32) || activation_slot(8 LE)`; `--circuit` defaults to PNS11
//! (`50 4e 53 0b` and 28 zero bytes). Rotations are append-only along the sequence [PNS10, PNS11]: a
//! recorded rotation cannot be moved, cancelled or replaced, and a new one must name a later circuit from a slot no
//! earlier than the latest one's.
//! `admit-native-ace` (sub-op 0x02) admits native ACE into the pool, or withdraws the admission:
//! `0x62 || 0x02 || nonce(8 LE) || asset_id(32) || admitted`, with the native ACE asset id. Genesis does not admit
//! it, so the pool accepts no native ACE until the founder does.

use ace_engine::executor::TransactionOp;
use ace_runtime::types::private_note::{PrivateAssetId, PRIVATE_NOTE_V11_CIRCUIT_ID};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let op = match args.first().map(String::as_str) {
        Some("set-controls") => set_controls(&args[1..]),
        Some("schedule-vk") => schedule_vk(&args[1..]),
        Some("admit-native-ace") => admit_native_ace(&args[1..]),
        _ => usage(),
    };
    let payload = op.encode();
    // The engine's own decoder, so the printed fields are what the chain will execute.
    let decoded = TransactionOp::decode(&payload).expect("the engine decodes its own encoding");
    eprintln!("decoded: {decoded:?}");
    println!("{}", hex::encode(payload));
}

fn set_controls(args: &[String]) -> TransactionOp {
    TransactionOp::PrivateNoteSetControls {
        nonce: flag_u64(args, "--nonce"),
        enabled: flag_bool(args, "--enabled"),
        shield_paused: flag_bool(args, "--shield-paused"),
        transfer_paused: flag_bool(args, "--transfer-paused"),
        unshield_paused: flag_bool(args, "--unshield-paused"),
    }
}

fn schedule_vk(args: &[String]) -> TransactionOp {
    let circuit_id = match optional_flag(args, "--circuit") {
        None => PRIVATE_NOTE_V11_CIRCUIT_ID,
        Some(raw) => {
            let bytes = hex::decode(raw.trim_start_matches("0x")).unwrap_or_else(|_| usage());
            bytes.try_into().unwrap_or_else(|_| usage())
        }
    };
    TransactionOp::PrivateNoteScheduleVkRotation {
        nonce: flag_u64(args, "--nonce"),
        circuit_id,
        activation_slot: flag_u64(args, "--slot"),
    }
}

fn admit_native_ace(args: &[String]) -> TransactionOp {
    TransactionOp::PrivateNoteAdmitAsset {
        nonce: flag_u64(args, "--nonce"),
        asset: PrivateAssetId::NATIVE_ACE.0,
        admitted: flag_bool(args, "--admitted"),
    }
}

fn optional_flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn flag_u64(args: &[String], name: &str) -> u64 {
    optional_flag(args, name).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage())
}

fn flag_bool(args: &[String], name: &str) -> bool {
    match optional_flag(args, name).as_deref() {
        Some("true") => true,
        Some("false") => false,
        _ => usage(),
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: encode_private_note_ctrl set-controls --nonce <n> --enabled <bool> --shield-paused <bool> \
         --transfer-paused <bool> --unshield-paused <bool>\n       \
         encode_private_note_ctrl schedule-vk --nonce <n> --slot <activation slot> [--circuit <64 hex>]\n       \
         encode_private_note_ctrl admit-native-ace --nonce <n> --admitted <bool>"
    );
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_engine::executor::{execute_transaction, ExecutionPolicy};
    use ace_engine::private_note::{
        is_private_asset_admitted, pending_vk_rotation, private_note_controls, PendingVkRotation,
    };
    use ace_model::account::{Account, AccountId};
    use ace_model::state_tree::StateTree;
    use ace_runtime::crypto::attestation::make_credential_ml_dsa_44;
    use ace_runtime::crypto::sig_algo::{LocalSigningKey, SignatureAlgorithm};
    use ace_runtime::types::attestation::{Attestation, Domain};
    use ace_runtime::types::transaction::Transaction;
    use sha2::{Digest, Sha256};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn schedule_vk_bytes_match_the_documented_layout() {
        let payload = schedule_vk(&args(&["--nonce", "258", "--slot", "1200000"])).encode();
        let mut expected = vec![0x62, 0x04];
        expected.extend_from_slice(&258u64.to_le_bytes());
        expected.extend_from_slice(&[0x50, 0x4e, 0x53, 0x0b]);
        expected.extend_from_slice(&[0u8; 28]);
        expected.extend_from_slice(&1_200_000u64.to_le_bytes());
        assert_eq!(payload, expected);
        assert!(matches!(
            TransactionOp::decode(&payload).unwrap(),
            TransactionOp::PrivateNoteScheduleVkRotation {
                nonce: 258,
                circuit_id: PRIVATE_NOTE_V11_CIRCUIT_ID,
                activation_slot: 1_200_000,
            }
        ));
    }

    #[test]
    fn schedule_vk_takes_an_explicit_circuit() {
        let circuit = "ab".repeat(32);
        let payload = schedule_vk(&args(&["--nonce", "1", "--slot", "2", "--circuit", &circuit])).encode();
        assert_eq!(&payload[10..42], &[0xab; 32]);
    }

    #[test]
    fn set_controls_bytes_match_the_documented_layout() {
        let payload = set_controls(&args(&[
            "--nonce", "3", "--enabled", "true", "--shield-paused", "false", "--transfer-paused", "true",
            "--unshield-paused", "false",
        ]))
        .encode();
        let mut expected = vec![0x62, 0x01];
        expected.extend_from_slice(&3u64.to_le_bytes());
        expected.extend_from_slice(&[1, 0, 1, 0]);
        assert_eq!(payload, expected);
        assert!(matches!(
            TransactionOp::decode(&payload).unwrap(),
            TransactionOp::PrivateNoteSetControls {
                nonce: 3,
                enabled: true,
                shield_paused: false,
                transfer_paused: true,
                unshield_paused: false,
            }
        ));
    }

    #[test]
    fn admit_native_ace_bytes_match_the_documented_layout() {
        let payload = admit_native_ace(&args(&["--nonce", "9", "--admitted", "true"])).encode();
        let mut expected = vec![0x62, 0x02];
        expected.extend_from_slice(&9u64.to_le_bytes());
        expected.extend_from_slice(&PrivateAssetId::NATIVE_ACE.0);
        expected.push(1);
        assert_eq!(payload, expected);
        assert!(matches!(
            TransactionOp::decode(&payload).unwrap(),
            TransactionOp::PrivateNoteAdmitAsset { nonce: 9, admitted: true, .. }
        ));
    }

    /// A founder transaction signed with ML-DSA-44, as `ace_submitSignedPayload` builds it.
    fn founder_tx(founder: AccountId, seed: &[u8; 32], payload: Vec<u8>) -> Transaction {
        let obj_hash: [u8; 32] = Sha256::digest(&payload).into();
        let domain = Domain::new(1, 0);
        let credential = make_credential_ml_dsa_44(seed, &obj_hash, &founder.0, &domain, &[0u8; 16]);
        Transaction::new(
            payload,
            Attestation { obj_hash, idcom: founder.0, domain, context_tag: [0u8; 16], credential },
        )
    }

    #[test]
    fn the_engine_accepts_the_founder_rotation_and_pause() {
        let seed = [0x5Au8; 32];
        let founder = AccountId::from_bytes([0xF0; 32]);
        let pubkey = LocalSigningKey::from_seed(&seed, SignatureAlgorithm::MlDsa44).unwrap().public_key();
        let mut tree = StateTree::new();
        tree.insert(Account::with_auth(founder, 1_000_000_000, pubkey));
        let policy = ExecutionPolicy { founder_id_com: Some(founder) };

        let rotation = schedule_vk(&args(&["--nonce", "0", "--slot", "500"])).encode();
        let receipt = execute_transaction(&mut tree, &founder_tx(founder, &seed, rotation), &policy).unwrap();
        assert!(receipt.success);
        assert_eq!(
            pending_vk_rotation(&tree),
            Some(PendingVkRotation { circuit_id: PRIVATE_NOTE_V11_CIRCUIT_ID, activation_slot: 500 })
        );

        // A second PNS11 rotation at another slot is refused: rotations are append-only.
        let moved = schedule_vk(&args(&["--nonce", "1", "--slot", "600"])).encode();
        let err = execute_transaction(&mut tree, &founder_tx(founder, &seed, moved), &policy).unwrap_err();
        assert!(err.to_string().contains("append-only"), "{err}");

        let pause = set_controls(&args(&[
            "--nonce", "1", "--enabled", "false", "--shield-paused", "true", "--transfer-paused", "true",
            "--unshield-paused", "true",
        ]))
        .encode();
        let receipt = execute_transaction(&mut tree, &founder_tx(founder, &seed, pause), &policy).unwrap();
        assert!(receipt.success);
        let controls = private_note_controls(&tree).unwrap();
        assert!(!controls.enabled && controls.shield_paused && controls.transfer_paused && controls.unshield_paused);

        assert!(!is_private_asset_admitted(&tree, PrivateAssetId::NATIVE_ACE));
        let admit = admit_native_ace(&args(&["--nonce", "2", "--admitted", "true"])).encode();
        let receipt = execute_transaction(&mut tree, &founder_tx(founder, &seed, admit), &policy).unwrap();
        assert!(receipt.success);
        assert!(is_private_asset_admitted(&tree, PrivateAssetId::NATIVE_ACE));
        assert_eq!(tree.get(&founder).unwrap().nonce, 3);
    }
}
