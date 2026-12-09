//! Wallet-side encryption (4.3) and member-side decapsulation (4.5).

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use alloc::vec::Vec;
use fips203::ml_kem_768::{CipherText, DecapsKey};
use fips203::traits::{Decaps, Encaps, SerDes};
use zeroize::Zeroizing;

use crate::committee::Committee;
use crate::encoding::{
    ct_eq32, kdf, pad_payload, sha256, tag, Header, TAG_AEAD, TAG_COEF, TAG_ENTRIES, TAG_KEM, TAG_SHARE,
    TAG_SIG_ENVELOPE, TAG_WRAP,
};
use crate::resolve::check_envelope;
use crate::{gf256, Error, CT_LEN, ENTRY_LEN, SECRET_LEN};

/// One committee position's entry `(ct_x, w_x, c_x)` (4.2).
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// ML-KEM-768 ciphertext.
    pub ct: [u8; CT_LEN],
    /// Wrapped share.
    pub w: [u8; SECRET_LEN],
    /// Share commitment.
    pub c: [u8; SECRET_LEN],
}

impl Entry {
    /// `ct_x ‖ w_x ‖ c_x`.
    pub fn encode(&self) -> [u8; ENTRY_LEN] {
        let mut out = [0u8; ENTRY_LEN];
        out[..CT_LEN].copy_from_slice(&self.ct);
        out[CT_LEN..CT_LEN + SECRET_LEN].copy_from_slice(&self.w);
        out[CT_LEN + SECRET_LEN..].copy_from_slice(&self.c);
        out
    }
}

impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Entry").field("c", &self.c).finish_non_exhaustive()
    }
}

/// The cryptographic part of an `EncryptedEnvelope` (4.2). The `credential` (the payer's
/// signature over [`Envelope::signing_message`]) belongs to the runtime type (R1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Public header.
    pub header: Header,
    /// One entry per committee position, in position order.
    pub entries: Vec<Entry>,
    /// AES-256-GCM-SIV ciphertext of the padded payload.
    pub body: Vec<u8>,
}

impl Envelope {
    /// `H(entries) = H(tag("ace/te/v1/entries") ‖ n ‖ (ct_x ‖ w_x ‖ c_x)…)` (4.1).
    pub fn entries_hash(&self) -> [u8; 32] {
        entries_hash(&self.entries)
    }

    /// Signature input for the `credential` (4.2): `tag(sig-envelope) ‖ header ‖ u32(n) ‖
    /// entries ‖ u32(len body) ‖ body`.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut m = tag(TAG_SIG_ENVELOPE);
        m.extend_from_slice(&self.encode());
        m
    }

    /// Length of [`Envelope::encode`].
    pub fn encoded_len(&self) -> usize {
        crate::HEADER_LEN + 4 + self.entries.len() * ENTRY_LEN + 4 + self.body.len()
    }

    /// Canonical encoding without the credential (4.1): `header ‖ u32(n) ‖ (ct_x ‖ w_x ‖ c_x)…
    /// ‖ u32(len body) ‖ body`. The runtime's `EncryptedEnvelope` appends the credential.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.encode());
        }
        out.extend_from_slice(&(self.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// Inverse of [`Envelope::encode`]; rejects trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (envelope, rest) = Self::decode_prefix(bytes)?;
        if !rest.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(envelope)
    }

    /// Decodes an [`Envelope::encode`] prefix of `bytes` and returns the bytes after it.
    /// Rejects truncation, more than [`crate::MAX_COMMITTEE_SIZE`] entries and a body longer
    /// than [`crate::MAX_BODY_LEN`]; never allocates beyond those limits and never panics.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
            if rest.len() < n {
                return Err(Error::Truncated);
            }
            let (head, tail) = rest.split_at(n);
            *rest = tail;
            Ok(head)
        }
        fn u32_len(rest: &mut &[u8]) -> Result<usize, Error> {
            let b = take(rest, 4)?;
            Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        }
        let mut rest = bytes;
        let mut header = [0u8; crate::HEADER_LEN];
        header.copy_from_slice(take(&mut rest, crate::HEADER_LEN)?);
        let n = u32_len(&mut rest)?;
        if n > crate::MAX_COMMITTEE_SIZE {
            return Err(Error::TooManyEntries);
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let e = take(&mut rest, ENTRY_LEN)?;
            let mut entry = Entry { ct: [0u8; CT_LEN], w: [0u8; SECRET_LEN], c: [0u8; SECRET_LEN] };
            entry.ct.copy_from_slice(&e[..CT_LEN]);
            entry.w.copy_from_slice(&e[CT_LEN..CT_LEN + SECRET_LEN]);
            entry.c.copy_from_slice(&e[CT_LEN + SECRET_LEN..]);
            entries.push(entry);
        }
        let body_len = u32_len(&mut rest)?;
        if body_len > crate::MAX_BODY_LEN {
            return Err(Error::BodyTooLong);
        }
        let body = take(&mut rest, body_len)?.to_vec();
        Ok((Envelope { header: Header::decode(&header), entries, body }, rest))
    }
}

/// A member's answer for one envelope (4.5).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ShareItem {
    /// The share `s_x`, which matched `c_x`.
    Share([u8; SECRET_LEN]),
    /// The entry could not be opened to a share matching `c_x`.
    Unavailable,
}

impl core::fmt::Debug for ShareItem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ShareItem::Share(_) => f.write_str("Share(..)"),
            ShareItem::Unavailable => f.write_str("Unavailable"),
        }
    }
}

/// Encrypts `payload` to `committee` (4.3 steps 2–6). `k` must come from the
/// operating-system CSPRNG (`crypto.getRandomValues` under wasm) and must never be
/// reused; this crate has no randomness source of its own. The caller signs
/// [`Envelope::signing_message`] (step 7).
pub fn encrypt(
    committee: &Committee,
    payer: [u8; 32],
    nonce: u64,
    size_bucket: u8,
    k: &[u8; SECRET_LEN],
    payload: &[u8],
) -> Result<Envelope, Error> {
    let header = Header {
        chain_id: committee.chain_id(),
        committee_root: committee.root(),
        payer,
        nonce,
        size_bucket,
    };
    let padded = Zeroizing::new(pad_payload(payload, size_bucket)?);
    let hdr = header.hash();
    let entries = derive_entries(committee, &hdr, k);
    let body = aead(&hdr, k)
        .encrypt(&Nonce::default(), Payload { msg: &padded, aad: &aad(&hdr, &entries) })
        .expect("AES-GCM-SIV encryption of a bucket-sized message cannot fail");
    Ok(Envelope { header, entries, body })
}

/// Opens the entry at `position` with the member's decapsulation key (4.5). Run only after
/// verifying a `CommitCertificate` for the including block; that check is the node's.
pub fn decrypt_share(
    committee: &Committee,
    position: u8,
    dk: &DecapsKey,
    envelope: &Envelope,
) -> Result<ShareItem, Error> {
    check_envelope(committee, envelope)?;
    if position == 0 || usize::from(position) > committee.n() {
        return Err(Error::InvalidPosition);
    }
    let hdr = envelope.header.hash();
    let entry = &envelope.entries[usize::from(position) - 1];
    let ct = CipherText::try_from_bytes(entry.ct).expect("fixed-size ciphertext always parses");
    let Ok(ss) = dk.try_decaps(&ct) else {
        return Ok(ShareItem::Unavailable);
    };
    let ss = Zeroizing::new(ss.into_bytes());
    let mut s = wrap_pad(&hdr, position, &entry.ct, &ss);
    for (b, w) in s.iter_mut().zip(entry.w.iter()) {
        *b ^= w;
    }
    if ct_eq32(&share_commitment(&hdr, position, &s), &entry.c) {
        Ok(ShareItem::Share(*s))
    } else {
        Ok(ShareItem::Unavailable)
    }
}

/// `c_x = H("ace/te/v1/share" ‖ hdr ‖ x ‖ s_x)` (4.3 step 5).
pub(crate) fn share_commitment(hdr: &[u8; 32], x: u8, s: &[u8; SECRET_LEN]) -> [u8; 32] {
    sha256(&[&tag(TAG_SHARE), hdr, &[x], s])
}

/// Steps 2–5 for every position: shares, encapsulations, wrapped shares and commitments.
pub(crate) fn derive_entries(committee: &Committee, hdr: &[u8; 32], k: &[u8; SECRET_LEN]) -> Vec<Entry> {
    let t = committee.t();
    // coeffs[0] = k, coeffs[1..t] = a_1..a_{t-1} = KDF("ace/te/v1/coef", hdr, k, 32(t-1)).
    let mut coeffs = Zeroizing::new(alloc::vec![[0u8; SECRET_LEN]; t]);
    coeffs[0] = *k;
    if t > 1 {
        let mut okm = Zeroizing::new(alloc::vec![0u8; (t - 1) * SECRET_LEN]);
        kdf(TAG_COEF, &[hdr], k, &mut okm);
        for (c, chunk) in coeffs[1..].iter_mut().zip(okm.chunks_exact(SECRET_LEN)) {
            c.copy_from_slice(chunk);
        }
    }
    (1..=committee.n() as u8)
        .map(|x| {
            let s = Zeroizing::new(gf256::eval(&coeffs, x));
            let mut m = Zeroizing::new([0u8; 32]);
            kdf(TAG_KEM, &[hdr, &[x]], k, &mut m[..]);
            let (ss, ct) = committee.key(x).encaps_from_seed(&m);
            let ss = Zeroizing::new(ss.into_bytes());
            let ct = ct.into_bytes();
            let mut w = wrap_pad(hdr, x, &ct, &ss);
            for (b, sb) in w.iter_mut().zip(s.iter()) {
                *b ^= sb;
            }
            Entry { ct, w: *w, c: share_commitment(hdr, x, &s) }
        })
        .collect()
}

/// AEAD cipher under `K = KDF("ace/te/v1/aead", hdr, k, 32)`.
pub(crate) fn aead(hdr: &[u8; 32], k: &[u8; SECRET_LEN]) -> Aes256GcmSiv {
    let mut key = Zeroizing::new([0u8; 32]);
    kdf(TAG_AEAD, &[hdr], k, &mut key[..]);
    Aes256GcmSiv::new_from_slice(&key[..]).expect("32-byte key")
}

/// Associated data `hdr ‖ H(entries)`.
pub(crate) fn aad(hdr: &[u8; 32], entries: &[Entry]) -> [u8; 64] {
    let mut ad = [0u8; 64];
    ad[..32].copy_from_slice(hdr);
    ad[32..].copy_from_slice(&entries_hash(entries));
    ad
}

fn entries_hash(entries: &[Entry]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(tag(TAG_ENTRIES));
    h.update([entries.len() as u8]);
    for e in entries {
        h.update(e.ct);
        h.update(e.w);
        h.update(e.c);
    }
    h.finalize().into()
}

/// `KDF("ace/te/v1/wrap", hdr ‖ x ‖ ct_x, ss_x, 32)` (4.3 step 4).
fn wrap_pad(hdr: &[u8; 32], x: u8, ct: &[u8; CT_LEN], ss: &[u8; 32]) -> Zeroizing<[u8; SECRET_LEN]> {
    let mut pad = Zeroizing::new([0u8; SECRET_LEN]);
    kdf(TAG_WRAP, &[hdr, &[x], ct], ss, &mut pad[..]);
    pad
}
