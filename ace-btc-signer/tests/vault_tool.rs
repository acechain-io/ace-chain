//! End-to-end check of `ace-btc-vault-tool`: a 3-of-5 file-based DKG, then
//! pooled and hatch key-path spends signed by three of the five shares through
//! the coordinator, verified as BIP-341 Schnorr signatures.

#[allow(dead_code)]
#[path = "../src/bin/ace-btc-vault-tool/ops.rs"]
mod ops;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ace_btc_signer::dkg::{Identifier, KeyPackage};
use ace_btc_signer::{InputSigningPolicy, MemorySessionJournal, VaultSigner};
use bitcoin::absolute::LockTime;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, XOnlyPublicKey,
};
use frost_secp256k1_tr as frost;
use ops::SignerLink;

const SIGNERS: u16 = 5;
const THRESHOLD: u16 = 3;
const CSV: u16 = 144;
const MAX_FEE: u64 = 2_000;

/// In-process stand-in for the signer daemon: it decodes the same line-JSON
/// requests as `src/main.rs` and calls `VaultSigner` directly, without the
/// independent ACE RPC checks.
struct InProcess(VaultSigner);

impl SignerLink for InProcess {
    fn call(&mut self, request: &serde_json::Value) -> ops::Result<String> {
        let session: [u8; 32] = hex::decode(request["session_id_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        match request["method"].as_str().unwrap() {
            "round1" => {
                let prevouts: Vec<TxOut> = request["prevouts_hex"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| deserialize(&hex::decode(p.as_str().unwrap()).unwrap()).unwrap())
                    .collect();
                let refunds_hex = request["input_hatch_refunds_hex"].as_array().unwrap();
                let refunds = if refunds_hex.is_empty() {
                    vec![None; prevouts.len()]
                } else {
                    refunds_hex
                        .iter()
                        .map(|r| {
                            Some(
                                hex::decode(r.as_str().unwrap())
                                    .unwrap()
                                    .try_into()
                                    .unwrap(),
                            )
                        })
                        .collect()
                };
                let policy = InputSigningPolicy {
                    canonical_unsigned_transaction: hex::decode(
                        request["unsigned_tx_hex"].as_str().unwrap(),
                    )
                    .unwrap(),
                    prevouts,
                    input_index: request["input_index"].as_u64().unwrap() as usize,
                    vault_script_pubkey: self.0.vault_script_pubkey().clone(),
                    max_fee_sats: request["requested_max_fee_sats"].as_u64().unwrap(),
                    taproot_internal_key: self.0.taproot_internal_key(),
                    reclaim_csv_delta: self.0.reclaim_csv_delta(),
                    input_hatch_refunds: refunds,
                };
                let commitments = self.0.round1(session, &policy).map_err(|e| e.to_string())?;
                Ok(hex::encode(commitments.serialize().unwrap()))
            }
            "round2" => {
                let package = frost::SigningPackage::deserialize(
                    &hex::decode(request["signing_package_hex"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
                let share = self
                    .0
                    .round2(session, &package)
                    .map_err(|e| e.to_string())?;
                Ok(hex::encode(share.serialize()))
            }
            other => panic!("unknown method {other}"),
        }
    }
}

fn copy_into(files: &[PathBuf], dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    for file in files {
        fs::copy(file, dir.join(file.file_name().unwrap())).unwrap();
    }
}

fn assert_key_path_signatures(tx: &Transaction, prevouts: &[TxOut]) {
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(tx);
    for (index, (input, prevout)) in tx.input.iter().zip(prevouts).enumerate() {
        assert_eq!(input.witness.len(), 1, "key-path witness is one signature");
        let signature = schnorr::Signature::from_slice(&input.witness[0]).unwrap();
        let sighash = cache
            .taproot_key_spend_signature_hash(
                index,
                &Prevouts::All(prevouts),
                TapSighashType::Default,
            )
            .unwrap();
        // P2TR scriptPubKey is OP_1 OP_PUSHBYTES_32 <output key Q>.
        let output_key =
            XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..]).unwrap();
        secp.verify_schnorr(
            &signature,
            &Message::from_digest(sighash.to_byte_array()),
            &output_key,
        )
        .unwrap_or_else(|e| panic!("input {index}: {e}"));
    }
}

#[test]
fn three_of_five_dkg_signs_pooled_and_hatch_key_spends() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "vault-tool-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let private = |id: u16| base.join(format!("participant-{id}"));
    let round1_dir = base.join("round1");
    let round2_dir = base.join("round2");

    let round1: Vec<PathBuf> = (1..=SIGNERS)
        .flat_map(|id| ops::dkg_part1(&private(id), id, SIGNERS, THRESHOLD).unwrap())
        .collect();
    copy_into(&round1, &round1_dir);
    let mut fingerprints = Vec::new();
    for id in 1..=SIGNERS {
        let (packages, fingerprint) = ops::dkg_part2(&private(id), id, &round1_dir).unwrap();
        assert_eq!(packages.len(), usize::from(SIGNERS - 1));
        copy_into(&packages, &round2_dir);
        fingerprints.push(fingerprint);
    }
    assert!(fingerprints.iter().all(|f| *f == fingerprints[0]));
    let publics: Vec<_> = (1..=SIGNERS)
        .map(|id| ops::dkg_part3(&private(id), id, &round2_dir, &fingerprints[0]).unwrap())
        .collect();
    assert!(publics.iter().all(|public| *public == publics[0]));
    for id in 1..=SIGNERS {
        let mode = fs::metadata(private(id).join(ops::KEY_PACKAGE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let public = ops::read_public_key_package(&private(1).join(ops::PUBLIC_KEY_PACKAGE)).unwrap();
    let internal = ops::internal_key(&public).unwrap();
    let vault = ops::vault_script_pubkey(&public).unwrap();
    // Only participants 2, 4 and 5 sign.
    let signers = || -> Vec<(Identifier, Box<dyn SignerLink>)> {
        [2u16, 4, 5]
            .into_iter()
            .map(|id| {
                let key =
                    KeyPackage::deserialize(&fs::read(private(id).join(ops::KEY_PACKAGE)).unwrap())
                        .unwrap();
                let identifier = *key.identifier();
                let signer = VaultSigner::with_hatch(
                    key,
                    None,
                    vault.clone(),
                    internal,
                    CSV,
                    MAX_FEE,
                    Box::<MemorySessionJournal>::default(),
                );
                (
                    identifier,
                    Box::new(InProcess(signer)) as Box<dyn SignerLink>,
                )
            })
            .collect()
    };

    // Pooled spend: two vault inputs, one external payout.
    let input = |n: u8| TxIn {
        previous_output: OutPoint {
            txid: Txid::from_byte_array([n; 32]),
            vout: 1,
        },
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    };
    let pooled_prevouts = vec![
        TxOut {
            value: Amount::from_sat(60_000),
            script_pubkey: vault.clone(),
        },
        TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: vault.clone(),
        },
    ];
    let payout = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
    let pooled_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![input(1), input(2)],
        output: vec![TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: payout,
        }],
    };
    let signed = ops::sign_transaction(
        &public,
        &mut signers(),
        &serialize(&pooled_tx),
        &pooled_prevouts,
        None,
        MAX_FEE,
    )
    .unwrap();
    assert_key_path_signatures(&signed, &pooled_prevouts);

    // Hatch sweep: one hatch deposit swept into the pooled vault.
    let refund = {
        let secp = Secp256k1::new();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[22u8; 32]).unwrap();
        bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret)
            .x_only_public_key()
            .0
            .serialize()
    };
    let (sweep, prevout) = ops::hatch_sweep(
        &internal,
        &refund,
        CSV,
        Txid::from_byte_array([9; 32]),
        0,
        50_000,
        1_500,
    )
    .unwrap();
    assert_eq!(sweep.output[0].script_pubkey, vault);
    let signed = ops::sign_transaction(
        &public,
        &mut signers(),
        &serialize(&sweep),
        std::slice::from_ref(&prevout),
        Some(&ops::HatchSweep {
            refund_xonly: refund,
            csv_delta: CSV,
            // The in-process signers here do not run the daemon's claimability checks.
            deposit_raw_tx: Vec::new(),
            intent: [0; 32],
            recipient: [0; 32],
        }),
        MAX_FEE,
    )
    .unwrap();
    assert_key_path_signatures(&signed, std::slice::from_ref(&prevout));
    ace_defi::bitcoin::verify_taproot_key_path_schnorr(&signed, 0, std::slice::from_ref(&prevout))
        .unwrap();

    fs::remove_dir_all(&base).unwrap();
}

/// Part 3 uses the round-1 packages part 2 verified. Replacing the shared
/// round-1 files between the two rounds, as whoever relays them could, does not
/// change the key; part 3 used to re-read them and trust whatever was there.
#[test]
fn round1_files_swapped_after_part2_do_not_reach_part3() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "vault-tool-swap-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let private = |id: u16| base.join(format!("participant-{id}"));
    let other = |id: u16| base.join(format!("other-{id}"));
    let round1_dir = base.join("round1");
    let round2_dir = base.join("round2");

    let round1: Vec<PathBuf> = (1..=SIGNERS)
        .flat_map(|id| ops::dkg_part1(&private(id), id, SIGNERS, THRESHOLD).unwrap())
        .collect();
    copy_into(&round1, &round1_dir);
    let mut fingerprint = [0u8; 32];
    for id in 1..=SIGNERS {
        let (packages, own) = ops::dkg_part2(&private(id), id, &round1_dir).unwrap();
        copy_into(&packages, &round2_dir);
        fingerprint = own;
    }
    // A second ceremony's round-1 packages replace the shared files.
    fs::remove_dir_all(&round1_dir).unwrap();
    let swapped: Vec<PathBuf> = (1..=SIGNERS)
        .flat_map(|id| ops::dkg_part1(&other(id), id, SIGNERS, THRESHOLD).unwrap())
        .collect();
    copy_into(&swapped, &round1_dir);

    let publics: Vec<_> = (1..=SIGNERS)
        .map(|id| ops::dkg_part3(&private(id), id, &round2_dir, &fingerprint).unwrap())
        .collect();
    assert!(publics.iter().all(|public| *public == publics[0]));
}

/// Round-2 packages are sealed to their recipient: the files a relay passes on
/// do not carry the secret share in the clear, and one swapped for another
/// participant's is refused.
#[test]
fn round2_packages_are_sealed_to_their_recipient() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "vault-tool-seal-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let private = |id: u16| base.join(format!("participant-{id}"));
    let round1_dir = base.join("round1");
    let round2_dir = base.join("round2");
    let round1: Vec<PathBuf> = (1..=SIGNERS)
        .flat_map(|id| ops::dkg_part1(&private(id), id, SIGNERS, THRESHOLD).unwrap())
        .collect();
    copy_into(&round1, &round1_dir);
    let mut fingerprint = [0u8; 32];
    for id in 1..=SIGNERS {
        let (packages, own) = ops::dkg_part2(&private(id), id, &round1_dir).unwrap();
        copy_into(&packages, &round2_dir);
        fingerprint = own;
    }
    // Part 3 does not run on a fingerprint other than this participant's own:
    // the participants did not see the same round-1 files.
    let err = ops::dkg_part3(&private(1), 1, &round2_dir, &[0x5a; 32]).unwrap_err();
    assert!(err.contains("not the agreed one"), "{err}");
    let sealed = fs::read(round2_dir.join(ops::round2_package_name(2, 1))).unwrap();
    assert!(ace_btc_signer::dkg::round2::Package::deserialize(&sealed).is_err());
    // Participant 1 gets the package 3 sent to 4 under the name of 2's.
    fs::copy(
        round2_dir.join(ops::round2_package_name(3, 4)),
        round2_dir.join(ops::round2_package_name(2, 1)),
    )
    .unwrap();
    let err = ops::dkg_part3(&private(1), 1, &round2_dir, &fingerprint).unwrap_err();
    assert!(err.contains("not sealed"), "{err}");
}
