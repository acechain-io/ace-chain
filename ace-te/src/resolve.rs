//! Verdicts for block N+1 (4.6) and execution order (4.7).

use aes_gcm_siv::aead::{Aead, Payload};
use aes_gcm_siv::Nonce;
use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::committee::{has_quorum, Committee};
use crate::encoding::{bucket_len, ct_eq32, sha256, tag, unpad_payload, TAG_ORDER, TAG_ORDER_KEY};
use crate::envelope::{aad, aead, derive_entries, share_commitment, Envelope, ShareItem};
use crate::{gf256, Error, AEAD_TAG_LEN, SECRET_LEN};

/// Why a claimed `Valid(k)` does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// The envelope does not fit the committee.
    Envelope(Error),
    /// Re-encapsulation from `k` differs from the entries on chain.
    EntriesMismatch,
    /// The body does not decrypt under the key derived from `k`.
    Aead,
    /// The decrypted plaintext is not a canonical padding.
    Padding,
    /// The inner payload does not parse or its transaction type is outside the whitelist.
    NotAllowed,
}

/// A verdict for one envelope of block N (4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// `Valid(k)`, with the inner payload to execute.
    Valid {
        /// The envelope key.
        k: [u8; SECRET_LEN],
        /// The inner payload.
        payload: Vec<u8>,
    },
    /// `Invalid(shares)`: `t` shares, each matching its `c_x`, in position order.
    Invalid {
        /// `(x, s_x)` pairs.
        shares: Vec<(u8, [u8; SECRET_LEN])>,
    },
    /// `Undecryptable`: the response set holds a quorum and fewer than `t` valid shares.
    Undecryptable,
}

/// The inclusion checks that need only the committee (4.4): `chain_id`, `committee_root`, entry count, bucket and body length. Signature, sequence number and
/// balance are the node's checks.
pub fn check_envelope(committee: &Committee, envelope: &Envelope) -> Result<(), Error> {
    let h = &envelope.header;
    if h.chain_id != committee.chain_id() {
        return Err(Error::WrongChain);
    }
    if h.committee_root != committee.root() {
        return Err(Error::WrongCommitteeRoot);
    }
    if envelope.entries.len() != committee.n() {
        return Err(Error::WrongEntryCount);
    }
    let len = bucket_len(h.size_bucket).ok_or(Error::UnknownBucket)?;
    if envelope.body.len() != len + AEAD_TAG_LEN {
        return Err(Error::WrongBodyLength);
    }
    Ok(())
}

/// Checks `Valid(k)` (4.6): re-running 4.3 steps 2–5 from `k` reproduces every entry byte for
/// byte, the body decrypts under the key derived from `k` (AES-GCM-SIV is deterministic, so a
/// verified tag means re-encryption reproduces the body), the padding is canonical, and
/// `inner_ok` accepts the payload. `inner_ok` is the node's parse-and-whitelist predicate
/// (4.8): it must return `false` for nested envelopes, `RegisterKemKey`, governance and
/// validator operations and evidence transactions. Exceeding the bucket's gas cap is not part
/// of the verdict: such an envelope stays Valid and fails at execution. Returns the
/// payload.
pub fn check_valid(
    committee: &Committee,
    envelope: &Envelope,
    k: &[u8; SECRET_LEN],
    inner_ok: impl Fn(&[u8]) -> bool,
) -> Result<Vec<u8>, Reject> {
    check_envelope(committee, envelope).map_err(Reject::Envelope)?;
    let hdr = envelope.header.hash();
    if derive_entries(committee, &hdr, k) != envelope.entries {
        return Err(Reject::EntriesMismatch);
    }
    let padded = Zeroizing::new(
        aead(&hdr, k)
            .decrypt(
                &Nonce::default(),
                Payload { msg: &envelope.body, aad: &aad(&hdr, &envelope.entries) },
            )
            .map_err(|_| Reject::Aead)?,
    );
    let payload = unpad_payload(&padded).ok_or(Reject::Padding)?;
    if !inner_ok(payload) {
        return Err(Reject::NotAllowed);
    }
    Ok(payload.to_vec())
}

/// Checks `Invalid(shares)`: exactly `t` shares at strictly increasing positions in `1..=n`
/// (the order makes the encoding canonical), each matching its `c_x`, whose
/// interpolation `k*` fails [`check_valid`]. [`resolve`] emits the shares in this order.
pub fn check_invalid(
    committee: &Committee,
    envelope: &Envelope,
    shares: &[(u8, [u8; SECRET_LEN])],
    inner_ok: impl Fn(&[u8]) -> bool,
) -> bool {
    if check_envelope(committee, envelope).is_err() || shares.len() != committee.t() {
        return false;
    }
    let hdr = envelope.header.hash();
    let mut prev = 0u8;
    for (x, s) in shares {
        let i = usize::from(*x);
        if *x <= prev || i > committee.n() {
            return false;
        }
        prev = *x;
        if !ct_eq32(&share_commitment(&hdr, *x, s), &envelope.entries[i - 1].c) {
            return false;
        }
    }
    let k = Zeroizing::new(gf256::interpolate_at_zero(shares));
    check_valid(committee, envelope, &k, inner_ok).is_err()
}

/// Checks `Undecryptable` (4.6) against the response set's answers for this envelope:
/// `(position, item)` per responder. The node verifies the response signatures and that each
/// responder sits at the stated position of block N's committee. Holds when every position
/// appears at most once, the distinct positions hold a quorum under [`has_quorum`] (equal voting power, 5.1), and fewer than
/// `t` of their shares match `c_x`.
pub fn check_undecryptable(committee: &Committee, envelope: &Envelope, responses: &[(u8, ShareItem)]) -> bool {
    if check_envelope(committee, envelope).is_err() {
        return false;
    }
    let Some(valid) = valid_shares(committee, envelope, responses) else {
        return false;
    };
    has_quorum(responses.len() as u64, committee.n() as u64) && valid.len() < committee.t()
}

/// The proposer's verdict for one envelope from the responses collected so far (4.6).
/// `None` while there are fewer than `t` valid shares and no quorum of responses.
pub fn resolve(
    committee: &Committee,
    envelope: &Envelope,
    responses: &[(u8, ShareItem)],
    inner_ok: impl Fn(&[u8]) -> bool,
) -> Option<Verdict> {
    check_envelope(committee, envelope).ok()?;
    let mut valid = valid_shares(committee, envelope, responses)?;
    let t = committee.t();
    if valid.len() >= t {
        valid.truncate(t);
        let k = Zeroizing::new(gf256::interpolate_at_zero(&valid));
        return Some(match check_valid(committee, envelope, &k, inner_ok) {
            Ok(payload) => Verdict::Valid { k: *k, payload },
            Err(_) => Verdict::Invalid { shares: valid },
        });
    }
    has_quorum(responses.len() as u64, committee.n() as u64).then_some(Verdict::Undecryptable)
}

/// Shares among `responses` that match their `c_x`, in position order. `None` if a position
/// is out of range or repeated.
fn valid_shares(
    committee: &Committee,
    envelope: &Envelope,
    responses: &[(u8, ShareItem)],
) -> Option<Vec<(u8, [u8; SECRET_LEN])>> {
    let hdr = envelope.header.hash();
    let mut by_position: [Option<&ShareItem>; 256] = [None; 256];
    for (x, item) in responses {
        let i = usize::from(*x);
        if *x == 0 || i > committee.n() || by_position[i].is_some() {
            return None;
        }
        by_position[i] = Some(item);
    }
    Some(
        by_position
            .iter()
            .enumerate()
            .filter_map(|(i, item)| match item {
                Some(ShareItem::Share(s))
                    if ct_eq32(&share_commitment(&hdr, i as u8, s), &envelope.entries[i - 1].c) =>
                {
                    Some((i as u8, *s))
                }
                _ => None,
            })
            .collect(),
    )
}

/// `seed_N = H(tag("ace/te/v1/order") ‖ N ‖ k of each Valid envelope, in ascending `env_hash`
/// order)` (4.7). `valid` holds `(env_hash, k)` ([`crate::envelope_hash`]).
pub fn ordering_seed(height: u64, valid: &[([u8; 32], [u8; SECRET_LEN])]) -> [u8; 32] {
    let mut sorted: Vec<&([u8; 32], [u8; SECRET_LEN])> = valid.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut input = Zeroizing::new(tag(TAG_ORDER));
    input.extend_from_slice(&height.to_be_bytes());
    for (_, k) in sorted {
        input.extend_from_slice(k);
    }
    sha256(&[&input])
}

/// Execution order of the Valid envelopes (4.7): indices into `txs` (`(payer, nonce)`) sorted
/// by `(H(tag("ace/te/v1/order-key") ‖ seed_N ‖ payer), nonce)`, so one payer's envelopes run consecutively by nonce.
pub fn execution_order(seed: &[u8; 32], txs: &[([u8; 32], u64)]) -> Vec<usize> {
    let mut keyed: Vec<([u8; 32], u64, usize)> = txs
        .iter()
        .enumerate()
        .map(|(i, (payer, nonce))| (sha256(&[&tag(TAG_ORDER_KEY), seed, payer]), *nonce, i))
        .collect();
    keyed.sort();
    keyed.into_iter().map(|(_, _, i)| i).collect()
}
