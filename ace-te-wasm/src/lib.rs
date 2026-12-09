//! Wallet-side envelope encryption for the encrypted lane.
//!
//! The cryptography is `ace-te`; this crate only parses the committee as JSON, draws `k` from
//! `crypto.getRandomValues` (src/wasm.rs, the only randomness source) and returns the
//! envelope's canonical bytes and its signing message.
//! [`evm_call`] builds the inner payload of a protected EVM call and selects its size bucket.
//!
//! The committee must be verified against the wallet's checkpoint and the commit certificates,
//! which [`proof::verify_committee_proof`] does. The wasm export
//! `encrypt_envelope` accepts only the opaque `VerifiedCommittee` handle that the wasm
//! `verify_committee_proof` returns, never committee JSON.

#![forbid(unsafe_code)]

use ace_te::{Committee, Member, EK_LEN};
use serde::Deserialize;

pub mod evm_call;
pub mod proof;

#[cfg(target_arch = "wasm32")]
mod wasm;

/// A committee as JSON, the shape `ace_getEncryptionCommittee` and `ace_getCommitteeProof`
/// return: hex byte strings, `n`, `t`, `committeeRoot` and members with their position `x`
/// (4.1). The parser recomputes positions, `n`, `t` and the root and rejects any mismatch.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CommitteeJson {
    genesis_hash: String,
    chain_id: u32,
    n: usize,
    t: usize,
    committee_root: String,
    members: Vec<MemberJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MemberJson {
    x: u8,
    id_com: String,
    signing_pubkey: String,
    ek: String,
    key_period: u64,
}

pub(crate) fn hex_array<const N: usize>(field: &str, s: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|e| format!("{field}: {e}"))?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| format!("{field}: {} bytes, expected {N}", b.len()))
}

/// Parses a committee JSON document into an [`ace_te::Committee`].
pub fn parse_committee(json: &str) -> Result<Committee, String> {
    let c: CommitteeJson = serde_json::from_str(json).map_err(|e| format!("committee: {e}"))?;
    let members = c
        .members
        .iter()
        .map(|m| {
            Ok(Member {
                id_com: hex_array::<32>("idCom", &m.id_com)?,
                signing_pubkey: hex::decode(m.signing_pubkey.strip_prefix("0x").unwrap_or(&m.signing_pubkey))
                    .map_err(|e| format!("signingPubkey: {e}"))?,
                ek: hex_array::<EK_LEN>("ek", &m.ek)?,
                key_period: m.key_period,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let committee = Committee::new(hex_array::<32>("genesisHash", &c.genesis_hash)?, c.chain_id, members)
        .map_err(|e| format!("committee: {e}"))?;
    if c.n != committee.n() || c.t != committee.t() {
        return Err(format!("committee: n = {}, t = {} do not match the members", c.n, c.t));
    }
    if hex_array::<32>("committeeRoot", &c.committee_root)? != committee.root() {
        return Err("committee: committeeRoot does not match the members".into());
    }
    for m in &c.members {
        let id_com = hex_array::<32>("idCom", &m.id_com)?;
        if committee.position_of(&id_com) != Some(m.x) {
            return Err(format!("committee: member {} is not at position {}", m.id_com, m.x));
        }
    }
    Ok(committee)
}

/// Length of the canonical encoding (`ace_te::Envelope::encode`, without the credential) of an
/// envelope in `size_bucket` encrypted to a committee of `n` members: `header ‖ u32(n) ‖ n
/// entries ‖ u32(len body) ‖ body`, the body being the padded bucket and the AEAD tag. With the
/// credential it is the envelope byte count of the inclusion fee. `None` for an
/// unknown bucket.
pub fn envelope_len(n: usize, size_bucket: u8) -> Option<usize> {
    let body = ace_te::bucket_len(size_bucket)? + ace_te::AEAD_TAG_LEN;
    Some(ace_te::HEADER_LEN + 4 + n * ace_te::ENTRY_LEN + 4 + body)
}

/// `env_hash` of a complete `EncryptedEnvelope` encoding: the envelope
/// ([`ace_te::Envelope::encode`]) followed by the payer's credential `u8(algorithm) ‖ u32(len) ‖
/// signature`. The wallet computes it itself and compares it with the hash
/// `ace_sendEncryptedTransaction` returns, then tracks the envelope under its own hash.
pub fn envelope_hash(encoding: &[u8]) -> [u8; 32] {
    ace_te::envelope_hash(encoding)
}

/// The committee JSON [`parse_committee`] reads, in position order (ace-rpc
/// `RpcEncryptionCommittee::from_committee`).
pub fn committee_to_json(committee: &Committee) -> serde_json::Value {
    serde_json::json!({
        "genesisHash": hex::encode(committee.genesis_hash()),
        "chainId": committee.chain_id(),
        "n": committee.n(),
        "t": committee.t(),
        "committeeRoot": hex::encode(committee.root()),
        "members": committee.members().iter().enumerate().map(|(i, m)| serde_json::json!({
            "x": i + 1,
            "idCom": hex::encode(m.id_com),
            "signingPubkey": hex::encode(&m.signing_pubkey),
            "ek": hex::encode(m.ek),
            "keyPeriod": m.key_period,
        })).collect::<Vec<_>>(),
    })
}
