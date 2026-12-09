//! Operator procedures for the FROST Bitcoin vault: the file-based DKG
//! ceremony, the signing coordinator, and the hatch sweep builder. `main.rs`
//! only parses arguments; the integration test drives these same functions.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use ace_btc_signer::dkg::{round1, round2, Identifier, PublicKeyPackage};
use ace_btc_signer::{
    aggregate_taproot_signature, attach_key_spend_signatures, authorize_key_spend,
    serialize_taproot_signature, signing_package, InputSigningPolicy,
};
use ace_defi::bitcoin::{
    hatch_merkle_root, hatch_script_pubkey_parts, pooled_key_path_script_pubkey, BITCOIN_DUST_SATS,
};
use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use frost_secp256k1_tr as frost;
use rand::rngs::OsRng;
use rand::RngCore;

pub type Result<T> = std::result::Result<T, String>;

const ROUND1_SECRET: &str = "round1-secret.bin";
/// X25519 key a participant receives its round-2 packages under (0600).
const IDENTITY_SECRET: &str = "identity-secret.bin";
const ROUND2_SECRET: &str = "round2-secret.bin";
/// The round-1 packages part 2 verified, kept for part 3. part 3 trusts them
/// without checking their proofs again, so they must not be re-read from the
/// shared directory, where whoever relays files could swap them.
const ROUND1_VERIFIED: &str = "round1-verified";
pub const KEY_PACKAGE: &str = "key-package.bin";
pub const PUBLIC_KEY_PACKAGE: &str = "public-key-package.bin";

/// Public round-1 package of participant `id`, broadcast to every participant.
pub fn round1_package_name(id: u16) -> String {
    format!("round1-{id}.pkg")
}

/// Public X25519 identity of participant `id`, broadcast with its round-1 package.
pub fn identity_name(id: u16) -> String {
    format!("identity-{id}.pub")
}

/// Round-2 package from `from` to `to`, encrypted to `to`'s identity.
pub fn round2_package_name(from: u16, to: u16) -> String {
    format!("round2-{from}-to-{to}.pkg")
}

fn identifier(id: u16) -> Result<Identifier> {
    Identifier::try_from(id).map_err(|e| e.to_string())
}

fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write a new file with `mode`; an existing file is never overwritten.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn read_round1(dir: &Path, me: u16, signers: u16) -> Result<BTreeMap<Identifier, round1::Package>> {
    let mut packages = BTreeMap::new();
    for id in (1..=signers).filter(|id| *id != me) {
        let bytes = read(&dir.join(round1_package_name(id)))?;
        packages.insert(
            identifier(id)?,
            round1::Package::deserialize(&bytes).map_err(|e| e.to_string())?,
        );
    }
    Ok(packages)
}

/// DKG round 1. Writes the round-1 secret package and an X25519 identity key
/// (0600) into the private `dir` and returns the paths of the public round-1
/// package and identity to broadcast.
pub fn dkg_part1(dir: &Path, id: u16, signers: u16, threshold: u16) -> Result<Vec<PathBuf>> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let (secret, package) =
        frost::keys::dkg::part1(identifier(id)?, signers, threshold, &mut OsRng)
            .map_err(|e| e.to_string())?;
    write_new(
        &dir.join(ROUND1_SECRET),
        &secret.serialize().map_err(|e| e.to_string())?,
        0o600,
    )?;
    let public = dir.join(round1_package_name(id));
    write_new(
        &public,
        &package.serialize().map_err(|e| e.to_string())?,
        0o644,
    )?;
    let identity = x25519_dalek::StaticSecret::random_from_rng(OsRng);
    write_new(&dir.join(IDENTITY_SECRET), identity.as_bytes(), 0o600)?;
    let identity_public = dir.join(identity_name(id));
    write_new(
        &identity_public,
        x25519_dalek::PublicKey::from(&identity).as_bytes(),
        0o644,
    )?;
    Ok(vec![public, identity_public])
}

fn read_identity_secret(dir: &Path) -> Result<x25519_dalek::StaticSecret> {
    let bytes: [u8; 32] = read(&dir.join(IDENTITY_SECRET))?
        .try_into()
        .map_err(|_| format!("{} is not 32 bytes", IDENTITY_SECRET))?;
    Ok(x25519_dalek::StaticSecret::from(bytes))
}

fn read_identity(dir: &Path, id: u16) -> Result<x25519_dalek::PublicKey> {
    let path = dir.join(identity_name(id));
    let bytes: [u8; 32] = read(&path)?
        .try_into()
        .map_err(|_| format!("{} is not 32 bytes", path.display()))?;
    Ok(x25519_dalek::PublicKey::from(bytes))
}

/// Digest of every participant's round-1 package and identity, in id order,
/// read from `verified` (the others') and `dir` (this participant's own).
/// Participants compare it over a channel the relay does not control before
/// round-2 packages are handed out: a relay that swapped any package or
/// identity gives participants different fingerprints.
fn ceremony_fingerprint(dir: &Path, verified: &Path, me: u16, signers: u16) -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"ace-btc-dkg-ceremony-v1");
    for id in 1..=signers {
        let source = if id == me { dir } else { verified };
        hasher.update(id.to_le_bytes());
        hasher.update(read(&source.join(round1_package_name(id)))?);
        hasher.update(read(&source.join(identity_name(id)))?);
    }
    Ok(hasher.finalize().into())
}

/// The key and associated data sealing the round-2 package from `from` to
/// `to`: X25519 between their identities, bound to the ceremony. Only the two
/// of them can open or forge it, so whoever relays it learns no share.
fn round2_seal(
    secret: &x25519_dalek::StaticSecret,
    peer: &x25519_dalek::PublicKey,
    fingerprint: &[u8; 32],
    from: u16,
    to: u16,
) -> Result<(chacha20poly1305::ChaCha20Poly1305, Vec<u8>)> {
    use chacha20poly1305::KeyInit;
    let shared = secret.diffie_hellman(peer);
    if !shared.was_contributory() {
        return Err("a participant identity is a low-order point".into());
    }
    let mut aad = b"ace-btc-dkg-round2-v1".to_vec();
    aad.extend_from_slice(fingerprint);
    aad.extend_from_slice(&from.to_le_bytes());
    aad.extend_from_slice(&to.to_le_bytes());
    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(fingerprint), shared.as_bytes())
        .expand(&aad, &mut key)
        .map_err(|e| e.to_string())?;
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(&key.into());
    zeroize::Zeroize::zeroize(&mut key);
    Ok((cipher, aad))
}

/// DKG round 2. Reads every other participant's round-1 package and identity
/// from `round1_dir`, writes the round-2 secret package (0600), and returns one
/// encrypted round-2 package path per recipient with the ceremony fingerprint
/// to compare before handing them out. The round-1 secret is removed.
pub fn dkg_part2(dir: &Path, id: u16, round1_dir: &Path) -> Result<(Vec<PathBuf>, [u8; 32])> {
    let secret_path = dir.join(ROUND1_SECRET);
    let secret =
        round1::SecretPackage::deserialize(&read(&secret_path)?).map_err(|e| e.to_string())?;
    if *secret.identifier() != identifier(id)? {
        return Err(format!(
            "{} belongs to another participant",
            secret_path.display()
        ));
    }
    let signers = *secret.max_signers();
    let received = read_round1(round1_dir, id, signers)?;
    let (secret, packages) =
        frost::keys::dkg::part2(secret, &received).map_err(|e| e.to_string())?;
    let verified = dir.join(ROUND1_VERIFIED);
    DirBuilder::new()
        .mode(0o700)
        .create(&verified)
        .map_err(|e| format!("{}: {e}", verified.display()))?;
    for from in (1..=signers).filter(|from| *from != id) {
        let package = &received[&identifier(from)?];
        write_new(
            &verified.join(round1_package_name(from)),
            &package.serialize().map_err(|e| e.to_string())?,
            0o600,
        )?;
        write_new(
            &verified.join(identity_name(from)),
            read_identity(round1_dir, from)?.as_bytes(),
            0o600,
        )?;
    }
    let fingerprint = ceremony_fingerprint(dir, &verified, id, signers)?;
    let identity = read_identity_secret(dir)?;
    write_new(
        &dir.join(ROUND2_SECRET),
        &secret.serialize().map_err(|e| e.to_string())?,
        0o600,
    )?;
    let mut paths = Vec::new();
    for to in (1..=signers).filter(|to| *to != id) {
        let package = packages
            .get(&identifier(to)?)
            .ok_or_else(|| format!("no round-2 package for participant {to}"))?;
        let path = dir.join(round2_package_name(id, to));
        let (cipher, aad) =
            round2_seal(&identity, &read_identity(&verified, to)?, &fingerprint, id, to)?;
        let plain = package.serialize().map_err(|e| e.to_string())?;
        // Each (ceremony, from, to) key seals exactly one message.
        let sealed = chacha20poly1305::aead::Aead::encrypt(
            &cipher,
            &Default::default(),
            chacha20poly1305::aead::Payload { msg: &plain, aad: &aad },
        )
        .map_err(|e| e.to_string())?;
        write_new(&path, &sealed, 0o600)?;
        paths.push(path);
    }
    fs::remove_file(&secret_path).map_err(|e| format!("{}: {e}", secret_path.display()))?;
    Ok((paths, fingerprint))
}

/// DKG round 3. Reads the round-1 packages part 2 verified and the round-2
/// packages addressed to `id`, writes this participant's `KeyPackage` (0600)
/// and the shared `PublicKeyPackage`, and removes the round-2 secret.
///
/// `agreed_fingerprint` is the ceremony fingerprint the participants agreed on
/// over a channel the relay does not control. Each seals its packages under the
/// fingerprint of what it saw, so a relay that gave two participants different
/// identities can still open and reseal a package between them; only the
/// comparison shows it, so this round does not run without its result.
pub fn dkg_part3(
    dir: &Path,
    id: u16,
    round2_dir: &Path,
    agreed_fingerprint: &[u8; 32],
) -> Result<PublicKeyPackage> {
    let secret_path = dir.join(ROUND2_SECRET);
    let secret =
        round2::SecretPackage::deserialize(&read(&secret_path)?).map_err(|e| e.to_string())?;
    if *secret.identifier() != identifier(id)? {
        return Err(format!(
            "{} belongs to another participant",
            secret_path.display()
        ));
    }
    let signers = *secret.max_signers();
    let verified = dir.join(ROUND1_VERIFIED);
    let received1 = read_round1(&verified, id, signers)?;
    let fingerprint = ceremony_fingerprint(dir, &verified, id, signers)?;
    if fingerprint != *agreed_fingerprint {
        return Err(format!(
            "this participant's ceremony fingerprint is {}, not the agreed one: \
             the round-1 files it received differ from the other participants'",
            hex::encode(fingerprint)
        ));
    }
    let identity = read_identity_secret(dir)?;
    let mut received2 = BTreeMap::new();
    for from in (1..=signers).filter(|from| *from != id) {
        let path = round2_dir.join(round2_package_name(from, id));
        let (cipher, aad) =
            round2_seal(&identity, &read_identity(&verified, from)?, &fingerprint, from, id)?;
        let bytes = chacha20poly1305::aead::Aead::decrypt(
            &cipher,
            &Default::default(),
            chacha20poly1305::aead::Payload { msg: &read(&path)?, aad: &aad },
        )
        .map_err(|_| format!("{}: not sealed by participant {from} for this ceremony", path.display()))?;
        received2.insert(
            identifier(from)?,
            round2::Package::deserialize(&bytes).map_err(|e| e.to_string())?,
        );
    }
    let (key, public) =
        frost::keys::dkg::part3(&secret, &received1, &received2).map_err(|e| e.to_string())?;
    write_new(
        &dir.join(KEY_PACKAGE),
        &key.serialize().map_err(|e| e.to_string())?,
        0o600,
    )?;
    write_new(
        &dir.join(PUBLIC_KEY_PACKAGE),
        &public.serialize().map_err(|e| e.to_string())?,
        0o644,
    )?;
    fs::remove_file(&secret_path).map_err(|e| format!("{}: {e}", secret_path.display()))?;
    let identity_path = dir.join(IDENTITY_SECRET);
    fs::remove_file(&identity_path).map_err(|e| format!("{}: {e}", identity_path.display()))?;
    Ok(public)
}

pub fn read_public_key_package(path: &Path) -> Result<PublicKeyPackage> {
    PublicKeyPackage::deserialize(&read(path)?).map_err(|e| e.to_string())
}

/// The group verifying key as the BIP-341 x-only internal key `P`.
pub fn internal_key(public: &PublicKeyPackage) -> Result<[u8; 32]> {
    let compressed = public
        .verifying_key()
        .serialize()
        .map_err(|e| e.to_string())?;
    if compressed.len() != 33 {
        return Err(format!(
            "unexpected group key encoding of {} bytes",
            compressed.len()
        ));
    }
    Ok(compressed[1..].try_into().expect("32 bytes"))
}

/// Pooled vault scriptPubKey `OP_1 || tweak(P, None)`.
pub fn vault_script_pubkey(public: &PublicKeyPackage) -> Result<ScriptBuf> {
    pooled_key_path_script_pubkey(&internal_key(public)?).map_err(|e| e.to_string())
}

/// One signer daemon reached over the line-JSON protocol of `src/main.rs`.
pub trait SignerLink {
    /// Send one request and return the daemon's `result_hex`, or its error.
    fn call(&mut self, request: &serde_json::Value) -> Result<String>;
}

/// One signer daemon reached over its Unix socket.
pub struct SocketLink {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl SocketLink {
    pub fn connect(path: &str) -> Result<Self> {
        let writer = UnixStream::connect(path).map_err(|e| format!("{path}: {e}"))?;
        let reader = BufReader::new(writer.try_clone().map_err(|e| e.to_string())?);
        Ok(Self { reader, writer })
    }
}

impl SignerLink for SocketLink {
    fn call(&mut self, request: &serde_json::Value) -> Result<String> {
        writeln!(self.writer, "{request}").map_err(|e| e.to_string())?;
        let mut line = String::new();
        self.reader
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        let response: serde_json::Value =
            serde_json::from_str(&line).map_err(|e| format!("signer response: {e}"))?;
        if response["ok"].as_bool() == Some(true) {
            response["result_hex"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "signer response has no result_hex".into())
        } else {
            Err(format!("signer refused: {}", response["error"]))
        }
    }
}

/// A single-input hatch sweep: its refund leaf, and the peg-in, intent and
/// recipient the signers check the sweep can be claimed for before signing.
#[derive(Debug, Clone)]
pub struct HatchSweep {
    pub refund_xonly: [u8; 32],
    pub csv_delta: u16,
    pub deposit_raw_tx: Vec<u8>,
    pub intent: [u8; 32],
    pub recipient: [u8; 32],
}

/// Sign every input of `unsigned_tx` with the given signers and return the
/// fully signed transaction. `hatch` is `Some` for a single-input hatch sweep
/// and `None` for a pooled vault spend.
pub fn sign_transaction(
    public: &PublicKeyPackage,
    signers: &mut [(Identifier, Box<dyn SignerLink>)],
    unsigned_tx: &[u8],
    prevouts: &[TxOut],
    hatch: Option<&HatchSweep>,
    max_fee_sats: u64,
) -> Result<Transaction> {
    let internal = internal_key(public)?;
    let vault = vault_script_pubkey(public)?;
    let hatch_deposit = hatch.map(|h| {
        serde_json::json!({
            "raw_tx_hex": hex::encode(&h.deposit_raw_tx),
            "intent_hex": hex::encode(h.intent),
            "recipient_hex": hex::encode(h.recipient),
        })
    });
    let (refunds, refunds_hex, csv_delta, merkle_root) = match hatch.map(|h| (h.refund_xonly, h.csv_delta)) {
        None => (vec![None; prevouts.len()], Vec::new(), 0, None),
        Some((refund, csv_delta)) => {
            if prevouts.len() != 1 {
                return Err("a hatch sweep has exactly one input".into());
            }
            let root =
                hatch_merkle_root(&internal, &refund, csv_delta).map_err(|e| e.to_string())?;
            (
                vec![Some(refund)],
                vec![hex::encode(refund)],
                csv_delta,
                Some(root),
            )
        }
    };
    let prevouts_hex: Vec<String> = prevouts.iter().map(|p| hex::encode(serialize(p))).collect();
    let mut signatures = Vec::with_capacity(prevouts.len());
    for input_index in 0..prevouts.len() {
        let policy = InputSigningPolicy {
            canonical_unsigned_transaction: unsigned_tx.to_vec(),
            prevouts: prevouts.to_vec(),
            input_index,
            vault_script_pubkey: vault.clone(),
            max_fee_sats,
            taproot_internal_key: internal,
            reclaim_csv_delta: csv_delta,
            input_hatch_refunds: refunds.clone(),
        };
        let digest = authorize_key_spend(&policy).map_err(|e| e.to_string())?;
        // Each daemon journals every session id it commits to, so every
        // attempt must use a fresh id.
        let mut session = [0u8; 32];
        OsRng.fill_bytes(&mut session);
        let round1_request = serde_json::json!({
            "method": "round1",
            "session_id_hex": hex::encode(session),
            "unsigned_tx_hex": hex::encode(unsigned_tx),
            "prevouts_hex": prevouts_hex,
            "input_index": input_index,
            "requested_max_fee_sats": max_fee_sats,
            "input_hatch_refunds_hex": refunds_hex,
            "hatch_deposit": hatch_deposit,
        });
        let mut commitments = BTreeMap::new();
        for (id, link) in signers.iter_mut() {
            let bytes = hex::decode(link.call(&round1_request)?).map_err(|e| e.to_string())?;
            commitments.insert(
                *id,
                frost::round1::SigningCommitments::deserialize(&bytes)
                    .map_err(|e| e.to_string())?,
            );
        }
        let package = signing_package(commitments, digest);
        let round2_request = serde_json::json!({
            "method": "round2",
            "session_id_hex": hex::encode(session),
            "signing_package_hex": hex::encode(package.serialize().map_err(|e| e.to_string())?),
        });
        let mut shares = BTreeMap::new();
        for (id, link) in signers.iter_mut() {
            let bytes = hex::decode(link.call(&round2_request)?).map_err(|e| e.to_string())?;
            shares.insert(
                *id,
                frost::round2::SignatureShare::deserialize(&bytes).map_err(|e| e.to_string())?,
            );
        }
        let signature = aggregate_taproot_signature(
            &package,
            &shares,
            public,
            merkle_root.as_ref().map(|root| root.as_slice()),
        )
        .map_err(|e| e.to_string())?;
        signatures.push(serialize_taproot_signature(&signature).map_err(|e| e.to_string())?);
    }
    attach_key_spend_signatures(unsigned_tx, &signatures).map_err(|e| e.to_string())
}

/// Unsigned sweep of one confirmed hatch deposit into the pooled vault,
/// paying `value_sats - fee_sats`, and the hatch prevout it spends.
pub fn hatch_sweep(
    internal: &[u8; 32],
    refund_xonly: &[u8; 32],
    csv_delta: u16,
    txid: Txid,
    vout: u32,
    value_sats: u64,
    fee_sats: u64,
) -> Result<(Transaction, TxOut)> {
    let prevout = TxOut {
        value: Amount::from_sat(value_sats),
        script_pubkey: hatch_script_pubkey_parts(internal, refund_xonly, csv_delta)
            .map_err(|e| e.to_string())?,
    };
    let paid = value_sats
        .checked_sub(fee_sats)
        .filter(|paid| *paid >= BITCOIN_DUST_SATS)
        .ok_or("the fee leaves less than dust for the pooled vault")?;
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid, vout },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(paid),
            script_pubkey: pooled_key_path_script_pubkey(internal).map_err(|e| e.to_string())?,
        }],
    };
    Ok((tx, prevout))
}
