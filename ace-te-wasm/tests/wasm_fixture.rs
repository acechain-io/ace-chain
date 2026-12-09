//! Native check of envelopes produced by the wasm build.
//!
//! `tests/fixtures/committee.json` is the committee below, for the committee parser tests. The
//! wasm export encrypts only to a `VerifiedCommittee` handle, so
//! `tests/wasm_fixture.mjs` loads the wasm package (`ace-te-wasm/pkg`), verifies the
//! seven-member `encryptionTarget` proof of `tests/fixtures/committee_proof.json`, encrypts to it
//! under Node.js and writes `tests/fixtures/wasm_envelopes.json`; `tests/wasm_fixture_browser.mjs`
//! does the same in headless Chromium and writes `tests/fixtures/browser_envelopes.json`. This
//! test verifies the same proof natively, decodes those bytes with its own parser, runs
//! `check_envelope`, opens every entry with the members' decapsulation keys, recovers `k` from a
//! threshold subset of shares and checks `Valid(k)` with `check_valid`.
//!
//! Regenerate: `ACE_TE_WRITE_COMMITTEE=1 cargo test --test wasm_fixture`,
//! `ACE_TE_WRITE_PROOF=1 cargo test --test committee_proof`, then
//! `node tests/wasm_fixture.mjs` and `node tests/wasm_fixture_browser.mjs`.

use ace_te::{
    check_envelope, check_valid, decrypt_share, derive_member_keypair, resolve, Committee, DecapsKey, Entry,
    Envelope, Header, ShareItem, Verdict, CT_LEN, ENTRY_LEN, HEADER_LEN, SECRET_LEN,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const N: usize = 7;
const CHAIN_ID: u32 = 122_756;
const PERIOD: u64 = 3;
const GENESIS: [u8; 32] = [0x6E; 32];

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Members `(id_com, signing_pubkey, ek, dk)` derived from fixed identity roots.
fn members() -> Vec<([u8; 32], Vec<u8>, Vec<u8>, DecapsKey)> {
    (0..N as u8)
        .map(|i| {
            let root: [u8; 32] = Sha256::digest([b"k2-root".as_slice(), &[i]].concat()).into();
            let id_com: [u8; 32] = Sha256::digest([b"k2-id_com".as_slice(), &[i]].concat()).into();
            let (ek, dk) = derive_member_keypair(&root, &GENESIS, CHAIN_ID, PERIOD);
            // Stand-in for a 1312-byte ML-DSA-44 public key; ace-te only commits to it.
            (id_com, vec![i; 1312], ek.to_vec(), dk)
        })
        .collect()
}

/// The committee in the shape `ace_getEncryptionCommittee` returns: members in position order.
fn committee_json() -> Value {
    let native = native_committee();
    json!({
        "genesisHash": hex::encode(GENESIS),
        "chainId": CHAIN_ID,
        "n": native.n(),
        "t": native.t(),
        "committeeRoot": hex::encode(native.root()),
        "members": native.members().iter().enumerate().map(|(i, m)| json!({
            "x": i + 1,
            "idCom": hex::encode(m.id_com),
            "signingPubkey": hex::encode(&m.signing_pubkey),
            "ek": hex::encode(m.ek),
            "keyPeriod": m.key_period,
        })).collect::<Vec<_>>(),
    })
}

fn native_committee() -> Committee {
    Committee::new(
        GENESIS,
        CHAIN_ID,
        members()
            .into_iter()
            .map(|(id_com, signing_pubkey, ek, _)| ace_te::Member {
                id_com,
                signing_pubkey,
                ek: ek.try_into().unwrap(),
                key_period: PERIOD,
            })
            .collect(),
    )
    .unwrap()
}

fn read_json(name: &str) -> Value {
    let path = fixtures().join(name);
    serde_json::from_slice(&std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// Independent decoder for `header ‖ u32(n) ‖ entries ‖ u32(len) ‖ body` (4.1).
fn decode_unsigned(bytes: &[u8]) -> Envelope {
    let mut at = 0;
    let mut take = |n: usize| {
        let s = &bytes[at..at + n];
        at += n;
        s
    };
    let header = Header::decode(take(HEADER_LEN).try_into().unwrap());
    let n = u32::from_be_bytes(take(4).try_into().unwrap()) as usize;
    let entries = (0..n)
        .map(|_| {
            let e = take(ENTRY_LEN);
            Entry {
                ct: e[..CT_LEN].try_into().unwrap(),
                w: e[CT_LEN..CT_LEN + SECRET_LEN].try_into().unwrap(),
                c: e[CT_LEN + SECRET_LEN..].try_into().unwrap(),
            }
        })
        .collect();
    let len = u32::from_be_bytes(take(4).try_into().unwrap()) as usize;
    let body = take(len).to_vec();
    assert_eq!(at, bytes.len(), "trailing bytes after the body");
    Envelope { header, entries, body }
}

#[test]
fn committee_fixture_is_current() {
    let generated = serde_json::to_string_pretty(&committee_json()).unwrap() + "\n";
    let path = fixtures().join("committee.json");
    if std::env::var_os("ACE_TE_WRITE_COMMITTEE").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), generated, "regenerate with ACE_TE_WRITE_COMMITTEE=1");
    // The crate's own parser yields the same committee as building it natively.
    assert_eq!(ace_te_wasm::parse_committee(&generated).unwrap().root(), native_committee().root());
}

/// The parser rejects a document whose `n`, `t`, `committeeRoot` or positions do not match
/// its members.
#[test]
fn committee_with_inconsistent_summary_fields_is_rejected() {
    let good = committee_json();
    let mutations: [fn(&mut Value); 5] = [
        |v| v["n"] = json!(v["n"].as_u64().unwrap() + 1),
        |v| v["t"] = json!(v["t"].as_u64().unwrap() + 1),
        |v| v["committeeRoot"] = json!("00".repeat(32)),
        |v| v["members"][0]["x"] = json!(2),
        |v| {
            v.as_object_mut().unwrap().remove("committeeRoot");
        },
    ];
    for mutate in mutations {
        let mut bad = good.clone();
        mutate(&mut bad);
        assert!(ace_te_wasm::parse_committee(&bad.to_string()).is_err(), "{bad}");
    }
}

#[test]
fn node_wasm_envelopes_pass_native_checks_with_k_recovered_from_shares() {
    check_fixture("wasm_envelopes.json");
}

#[test]
fn browser_wasm_envelopes_pass_native_checks_with_k_recovered_from_shares() {
    check_fixture("browser_envelopes.json");
}

/// The committee of `encryptionTarget` in `committee_proof.json`, verified natively at the
/// fixture's `nowMs`, and its members' `(id_com, dk)`: validators 0..7 of
/// `tests/committee_proof.rs` (identity root `SHA-256("a2-root" ‖ i)`, `id_com`
/// `SHA-256("a2-id_com" ‖ i)`, key period 0).
fn encryption_target() -> (Committee, Vec<([u8; 32], DecapsKey)>) {
    let proof = read_json("committee_proof.json");
    let target = &proof["encryptionTarget"];
    let checkpoint = ace_te_wasm::proof::parse_checkpoint(&target["checkpoint"].to_string()).unwrap();
    let page = target["pages"][0].to_string();
    let committee = ace_te_wasm::proof::verify_committee_proof(&checkpoint, &[&page], proof["nowMs"].as_u64().unwrap())
        .unwrap()
        .committee;
    let keys = (0..7u8)
        .map(|i| {
            let root: [u8; 32] = Sha256::digest([b"a2-root".as_slice(), &[i]].concat()).into();
            let id_com: [u8; 32] = Sha256::digest([b"a2-id_com".as_slice(), &[i]].concat()).into();
            (id_com, derive_member_keypair(&root, &GENESIS, CHAIN_ID, 0).1)
        })
        .collect();
    (committee, keys)
}

fn check_fixture(name: &str) {
    let (committee, members) = encryption_target();
    let dk_at = |x: u8| {
        let id = committee.members()[usize::from(x) - 1].id_com;
        &members.iter().find(|m| m.0 == id).unwrap().1
    };
    let t = committee.t();
    assert_eq!((committee.n(), t), (7, 3));

    let fixture = read_json(name);
    let cases = fixture["envelopes"].as_array().unwrap();
    assert!(cases.len() >= 3);
    let mut keys = Vec::new();
    for case in cases {
        let bytes = unhex(&case["envelope"]);
        let env = decode_unsigned(&bytes);
        assert_eq!(Envelope::decode(&bytes).unwrap(), env);
        assert_eq!(env.encode(), bytes);
        assert_eq!(ace_te_wasm::envelope_len(committee.n(), env.header.size_bucket), Some(bytes.len()));

        // Public header as the wallet was asked to build it.
        assert_eq!(env.header.chain_id, CHAIN_ID);
        assert_eq!(env.header.committee_root, committee.root());
        assert_eq!(env.header.payer.to_vec(), unhex(&case["payer"]));
        assert_eq!(env.header.nonce, case["nonce"].as_str().unwrap().parse::<u64>().unwrap());
        assert_eq!(u64::from(env.header.size_bucket), case["sizeBucket"].as_u64().unwrap());
        check_envelope(&committee, &env).unwrap();
        assert_eq!(env.signing_message(), unhex(&case["signingMessage"]));

        // Every member opens its entry; any t of the shares give the same k.
        let responses: Vec<(u8, ShareItem)> = (1..=committee.n() as u8)
            .map(|x| (x, decrypt_share(&committee, x, dk_at(x), &env).unwrap()))
            .collect();
        assert!(responses.iter().all(|(_, s)| matches!(s, ShareItem::Share(_))));
        let payload = unhex(&case["payload"]);
        let mut k_seen = None;
        for subset in [&responses[..t], &responses[committee.n() - t..], &[responses[0], responses[3], responses[6]][..]] {
            let Some(Verdict::Valid { k, payload: p }) = resolve(&committee, &env, subset, |_| true) else {
                panic!("wasm envelope did not resolve to Valid");
            };
            assert_eq!(p, payload);
            assert_eq!(*k_seen.get_or_insert(k), k);
        }
        let k = k_seen.unwrap();
        assert_eq!(check_valid(&committee, &env, &k, |_| true).unwrap(), payload);
        keys.push(k);
    }
    // Identical inputs (cases 0 and 1) still give different keys: k is drawn per call.
    assert_eq!(cases[0]["payload"], cases[1]["payload"]);
    assert_eq!(cases[0]["nonce"], cases[1]["nonce"]);
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), cases.len(), "two wasm envelopes share k");
}
