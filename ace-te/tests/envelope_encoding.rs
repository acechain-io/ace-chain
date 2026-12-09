//! Canonical envelope encoding (4.1): `Envelope::encode` / `decode` / `decode_prefix`.

mod common;

use ace_te::*;
use common::Fixture;

fn sample() -> Envelope {
    Fixture::new(4).encrypt(&[0x11; 32], b"inner")
}

#[test]
fn round_trip_and_layout() {
    let env = sample();
    let bytes = env.encode();
    assert_eq!(bytes.len(), env.encoded_len());
    assert_eq!(Envelope::decode(&bytes).unwrap(), env);
    // header ‖ u32(n) ‖ entries ‖ u32(len body) ‖ body.
    assert_eq!(&bytes[..HEADER_LEN], &env.header.encode());
    assert_eq!(&bytes[HEADER_LEN..HEADER_LEN + 4], &4u32.to_be_bytes());
    let body_at = HEADER_LEN + 4 + 4 * ENTRY_LEN;
    assert_eq!(&bytes[HEADER_LEN + 4..body_at], &env.entries.iter().flat_map(|e| e.encode()).collect::<Vec<_>>()[..]);
    assert_eq!(&bytes[body_at..body_at + 4], &(env.body.len() as u32).to_be_bytes());
    assert_eq!(&bytes[body_at + 4..], &env.body[..]);
    // The signing message is the tagged encoding.
    assert_eq!(env.signing_message(), [tag(TAG_SIG_ENVELOPE), bytes].concat());
}

#[test]
fn decode_prefix_returns_the_rest() {
    let env = sample();
    let mut bytes = env.encode();
    bytes.extend_from_slice(b"credential");
    let (decoded, rest) = Envelope::decode_prefix(&bytes).unwrap();
    assert_eq!(decoded, env);
    assert_eq!(rest, b"credential");
    assert_eq!(Envelope::decode(&bytes), Err(Error::TrailingBytes));
}

#[test]
fn decode_rejects_every_truncation() {
    let bytes = sample().encode();
    for len in 0..bytes.len() {
        assert_eq!(Envelope::decode(&bytes[..len]), Err(Error::Truncated), "length {len}");
    }
}

#[test]
fn decode_rejects_too_many_entries_and_oversize_body() {
    let env = sample();
    let mut bytes = env.encode();
    bytes[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&(MAX_COMMITTEE_SIZE as u32 + 1).to_be_bytes());
    assert_eq!(Envelope::decode(&bytes), Err(Error::TooManyEntries));
    bytes[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(Envelope::decode(&bytes), Err(Error::TooManyEntries));

    let at_cap = Envelope { entries: vec![env.entries[0].clone(); MAX_COMMITTEE_SIZE], ..env.clone() };
    assert_eq!(Envelope::decode(&at_cap.encode()).unwrap(), at_cap);

    let max_body = Envelope { body: vec![0; MAX_BODY_LEN], ..env.clone() };
    assert_eq!(Envelope::decode(&max_body.encode()).unwrap(), max_body);
    let long_body = Envelope { body: vec![0; MAX_BODY_LEN + 1], ..env.clone() };
    assert_eq!(Envelope::decode(&long_body.encode()), Err(Error::BodyTooLong));
    // A huge declared length is rejected before any allocation or read.
    let mut huge = env.encode();
    let body_at = HEADER_LEN + 4 + env.entries.len() * ENTRY_LEN;
    huge[body_at..body_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(Envelope::decode(&huge), Err(Error::BodyTooLong));
}
