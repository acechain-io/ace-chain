//! Regression and property tests for K1.

mod common;

use ace_te::*;
use common::*;
use proptest::prelude::*;

// ---------------------------------------------------------------- 5.1 threshold and quorum

#[test]
fn threshold_table_matches_design_5_1() {
    // (n, q, f, t) from the table in 5.1.
    for (n, q, f, t) in [
        (3, 3, 0, 3),
        (4, 3, 1, 2),
        (7, 5, 2, 3),
        (10, 7, 3, 4),
        (21, 15, 6, 9),
        (31, 21, 10, 11),
        (64, 43, 21, 22),
    ] {
        assert_eq!((quorum_size(n), max_faulty(n), threshold(n)), (q, f, t), "n = {n}");
    }
}

#[test]
fn mirrored_has_quorum_equals_ace_runtime() {
    for total in 0..=300u64 {
        for votes in 0..=total + 3 {
            assert_eq!(
                has_quorum(votes, total),
                ace_runtime::config::has_quorum(votes, total),
                "votes {votes}, total {total}"
            );
            // Equal voting power of 100 per validator (5.1) gives the same answer as counts.
            assert_eq!(
                has_quorum(votes * 100, total * 100),
                ace_runtime::config::has_quorum(votes, total)
            );
        }
    }
    for (v, t) in [(u64::MAX, u64::MAX), (u64::MAX / 3 * 2, u64::MAX), (u64::MAX / 3 * 2 + 1, u64::MAX)] {
        assert_eq!(has_quorum(v, t), ace_runtime::config::has_quorum(v, t));
    }
}

// ---------------------------------------------------------------- known-answer vectors

/// Frozen on 2026-11-27 from this implementation. Any change here changes the wire format
/// or the derivations and must be deliberate.
#[test]
fn known_answer_vectors() {
    let f = Fixture::new(4);
    let env = f.encrypt(&[0x42; 32], b"known-answer payload");
    let (ek0, _) = derive_member_keypair(&[0x11; 32], &GENESIS, CHAIN_ID, PERIOD);
    let got = [
        hex(&sha(&ek0)),
        hex(&f.committee.root()),
        hex(&env.header.hash()),
        hex(&env.entries_hash()),
        hex(&sha(&env.body)),
        hex(&sha(&env.signing_message())),
        hex(&ordering_seed(9, &[([1; 32], [0x42; 32]), ([0; 32], [0x24; 32])])),
        hex(&envelope_hash(&env.signing_message())),
        hex(&encrypted_root(&[[1; 32], [2; 32]])),
        hex(&material_hash(b"resolution", &[3; 32])),
        hex(&execution_order(&[5; 32], &[([1; 32], 0), ([2; 32], 0), ([3; 32], 0), ([1; 32], 1)])
            .iter()
            .map(|i| *i as u8)
            .collect::<Vec<_>>()),
    ];
    // Each member's share is f(x); the vector also fixes the share of position 1.
    let ShareItem::Share(s1) = decrypt_share(&f.committee, 1, f.dk_at(1), &env).unwrap() else {
        panic!("position 1 must open");
    };
    assert_eq!(got, KAT.map(String::from));
    assert_eq!(hex(&s1), KAT_SHARE_1);
}

const KAT: [&str; 11] = [
    // SHA-256 of a derived member encapsulation key
    "b20cf1eae1d2471bfd13a1f8a30d663b5a9a31567abe75a69244e3ab67e0b8d8",
    // committee_root
    "9019c46e4d5b331345b378a7a2dfc109aac37b31d3207026a5106818ee218dff",
    // hdr
    "7c342229e06f3f06199f5826e894d7fcbfdbdb906e07775afad4b2b248d84c7d",
    // H(entries)
    "5bfec0cf35480440cb50b7ea8f748fc9e1e53ee87a410a4f1227caa0cc090122",
    // SHA-256 of body
    "b565e523a563d53e6808e5c5ecc190c9a4ff4ca17f3aa6fcc3ba8c65ca940adb",
    // SHA-256 of the envelope signature input
    "1e28f275f156a7e0f4834db43e1e59f686fc8c9bdd61d682207f4a85f80d6725",
    // seed_N
    "0d7930bde6fd05f7c09a25ce833344d9f8bda115b9b69b17f85a6ea2492008f5",
    // env_hash over the signature input (stand-in for the R1 canonical encoding)
    "9b57f7150f268dd8647d48890abd76d04dd58941bc603496d8f38af18ff57883",
    // encrypted_root
    "90ffcc13b8caa39576f16c0b0a3b6cdd150cba0a28c40478dbd8cd77325601fb",
    // material hash (inner resolution hash tagged, K1-1)
    "3b59752cab4eb9d1aea7b9ead69ea9b0df568a876f2a0c2be08f1cae3439d297",
    // execution order
    "02010003",
];
const KAT_SHARE_1: &str = "5d6797717beae7cd53a6a0297c1288237e15a35acbfd4065a7ad9f9f445403cb";

// ---------------------------------------------------------------- ACE-GF derivation

/// `derive_member_keypair` equals the vendored wallet's ACE-GF derivation from a REV32
/// identity root with a byte context, called directly.
#[test]
fn derivation_matches_vendored_acegf_wallet() {
    use acegf::acegf_core::ACEGFCore;
    use acegf::pqclean_ffi::MlKem768;
    use fips203::traits::SerDes;
    for (root, genesis, chain_id, period) in [
        ([0x5A; 32], GENESIS, CHAIN_ID, 3u64),
        ([0x00; 32], [0; 32], 122_766, 0),
        ([0xFF; 32], [0x12; 32], 122_776, u64::MAX),
    ] {
        let context = kem_context(&genesis, chain_id, period);
        let seed = ACEGFCore::derive_ml_kem_seed_from_rev32_with_context(&root, &context).unwrap();
        let (ek, dk) = MlKem768::keypair_from_seed(&seed).unwrap();
        let (ek2, dk2) = derive_member_keypair(&root, &genesis, chain_id, period);
        assert_eq!(ek, ek2);
        assert_eq!(*dk, dk2.into_bytes());
    }

    // Context layout tag("ace/te-kem/v1") ‖ genesis_hash ‖ u32 chain_id ‖ u64 period; keys
    // differ per period, chain and genesis.
    let identity_root = [0x5A; 32];
    let context = kem_context(&GENESIS, CHAIN_ID, 3);
    let (ek2, _) = derive_member_keypair(&identity_root, &GENESIS, CHAIN_ID, 3);
    assert_eq!(&context[..14], tag(b"ace/te-kem/v1").as_slice());
    assert_eq!(&context[14..46], &GENESIS);
    assert_eq!(&context[46..50], &CHAIN_ID.to_be_bytes());
    assert_eq!(&context[50..], &3u64.to_be_bytes());
    assert_ne!(derive_member_keypair(&identity_root, &GENESIS, CHAIN_ID, 4).0, ek2);
    assert_ne!(derive_member_keypair(&identity_root, &GENESIS, CHAIN_ID + 1, 3).0, ek2);
    assert_ne!(derive_member_keypair(&identity_root, &[0; 32], CHAIN_ID, 3).0, ek2);
}

// ---------------------------------------------------------------- round trip

#[test]
fn honest_envelope_resolves_valid_for_each_size() {
    for n in [1, 2, 3, 4, 5, 7] {
        let f = Fixture::new(n);
        let k = [n as u8; 32];
        let env = f.encrypt(&k, b"transfer 10 to bob");
        assert_eq!(env.body.len(), 512 + AEAD_TAG_LEN);
        assert_eq!(env.entries.len(), n);
        let r = f.responses(&env);
        assert!(r.iter().all(|(_, i)| matches!(i, ShareItem::Share(_))));
        assert_eq!(
            resolve(&f.committee, &env, &r, any_payload),
            Some(Verdict::Valid { k, payload: b"transfer 10 to bob".to_vec() })
        );
        assert_eq!(check_valid(&f.committee, &env, &k, any_payload).unwrap(), b"transfer 10 to bob");
        assert!(!check_undecryptable(&f.committee, &env, &r));
    }
}

#[test]
fn buckets_and_payload_limits() {
    let f = Fixture::new(3);
    for (b, len) in SIZE_BUCKETS.iter().enumerate() {
        let max = max_payload_len(b as u8).unwrap();
        assert_eq!(max, len - 4);
        let payload = vec![7u8; max];
        let env = encrypt(&f.committee, [1; 32], 0, b as u8, &[9; 32], &payload).unwrap();
        assert_eq!(env.body.len(), len + AEAD_TAG_LEN);
        assert_eq!(check_valid(&f.committee, &env, &[9; 32], any_payload).unwrap(), payload);
        assert_eq!(
            encrypt(&f.committee, [1; 32], 0, b as u8, &[9; 32], &vec![0; max + 1]).unwrap_err(),
            Error::PayloadTooLarge
        );
    }
    assert_eq!(encrypt(&f.committee, [1; 32], 0, 5, &[9; 32], b"").unwrap_err(), Error::UnknownBucket);
}

// ---------------------------------------------------------------- t-subset consistency

proptest! {
    #![proptest_config(ProptestConfig { cases: 8, ..ProptestConfig::default() })]

    /// Every `t`-subset of valid shares reconstructs the same `k` (3.4).
    #[test]
    fn every_t_subset_reconstructs_the_same_k(
        k in any::<[u8; 32]>(),
        payload in proptest::collection::vec(any::<u8>(), 0..200),
        n in prop::sample::select(vec![3usize, 4, 5, 7]),
    ) {
        let f = Fixture::new(n);
        let env = f.encrypt(&k, &payload);
        let r = f.responses(&env);
        let t = f.committee.t();
        for subset in subsets(n, t) {
            let part: Vec<_> = subset.iter().map(|i| r[*i]).collect();
            prop_assert_eq!(
                resolve(&f.committee, &env, &part, any_payload),
                Some(Verdict::Valid { k, payload: payload.clone() })
            );
        }
        // Fewer than t shares and no quorum: no verdict yet.
        let part: Vec<_> = r[..t - 1].to_vec();
        if !has_quorum((t - 1) as u64, n as u64) {
            prop_assert_eq!(resolve(&f.committee, &env, &part, any_payload), None);
        }
    }
}

// ---------------------------------------------------------------- tampering

/// All verdicts reachable from responses to `env`: one per `t`-subset of valid shares, and
/// one per quorum-sized response set.
fn all_verdicts(f: &Fixture, env: &Envelope, check: impl Fn(&[u8]) -> bool + Copy) -> Vec<Verdict> {
    let n = f.committee.n();
    let t = f.committee.t();
    let r = f.responses(env);
    let valid: Vec<_> = r.iter().copied().filter(|(_, i)| matches!(i, ShareItem::Share(_))).collect();
    let mut out = Vec::new();
    for subset in subsets(valid.len(), t) {
        let part: Vec<_> = subset.iter().map(|i| valid[*i]).collect();
        let v = resolve(&f.committee, env, &part, check).unwrap();
        if let Verdict::Invalid { shares } = &v {
            assert!(check_invalid(&f.committee, env, shares, check));
        }
        out.push(v);
    }
    for size in quorum_size(n)..=n {
        for subset in subsets(n, size) {
            let part: Vec<_> = subset.iter().map(|i| r[*i]).collect();
            let v = resolve(&f.committee, env, &part, check).unwrap();
            if v == Verdict::Undecryptable {
                assert!(check_undecryptable(&f.committee, env, &part));
            }
            out.push(v);
        }
    }
    out
}

fn tampered(env: &Envelope, x: usize, field: usize) -> Envelope {
    let mut e = env.clone();
    match field {
        0 => e.entries[x].ct[17] ^= 1,
        1 => e.entries[x].w[3] ^= 0x80,
        2 => e.entries[x].c[31] ^= 1,
        _ => e.body[x] ^= 1,
    }
    e
}

#[test]
fn tampering_any_single_entry_is_invalid_for_every_subset() {
    for n in [3, 4, 7] {
        let f = Fixture::new(n);
        let k = [0x33; 32];
        let env = f.encrypt(&k, b"swap 1 ETH");
        for x in 0..n {
            for field in 0..4 {
                let e = tampered(&env, x, field);
                assert!(check_valid(&f.committee, &e, &k, any_payload).is_err());
                let verdicts = all_verdicts(&f, &e, any_payload);
                assert!(!verdicts.is_empty());
                for v in &verdicts {
                    assert!(
                        matches!(v, Verdict::Invalid { .. } | Verdict::Undecryptable),
                        "n {n}, x {x}, field {field}: {v:?}"
                    );
                }
                // With n >= 4 there are at least t valid shares left, so the verdict is
                // Invalid from every t-subset and no quorum can make it Undecryptable.
                if n >= 4 {
                    assert!(verdicts.iter().all(|v| matches!(v, Verdict::Invalid { .. })), "n {n}");
                }
            }
        }
    }
}

/// An entry taken from an honest encryption of a different `k` under the same header: its
/// share passes `c_x`, so subsets that include it reconstruct a different `k*`. Every subset
/// must still conclude Invalid.
#[test]
fn spliced_entry_from_another_key_is_invalid_for_every_subset() {
    for n in [4, 7] {
        let f = Fixture::new(n);
        let a = f.encrypt(&[1; 32], b"a");
        let b = f.encrypt(&[2; 32], b"a");
        for x in 0..n {
            let mut e = a.clone();
            e.entries[x] = b.entries[x].clone();
            assert!(f.responses(&e).iter().all(|(_, i)| matches!(i, ShareItem::Share(_))));
            for v in all_verdicts(&f, &e, any_payload) {
                assert!(matches!(v, Verdict::Invalid { .. }), "n {n}, x {x}: {v:?}");
            }
        }
    }
}

#[test]
fn wrong_k_is_rejected() {
    let f = Fixture::new(4);
    let k = [0x77; 32];
    let env = f.encrypt(&k, b"payload");
    let mut wrong = k;
    wrong[0] ^= 1;
    assert_eq!(check_valid(&f.committee, &env, &wrong, any_payload), Err(Reject::EntriesMismatch));
    assert_eq!(check_valid(&f.committee, &env, &[0; 32], any_payload), Err(Reject::EntriesMismatch));
    // Honest envelope: t valid shares never support an Invalid claim.
    let r = f.responses(&env);
    let shares: Vec<_> = r[..2]
        .iter()
        .map(|(x, i)| match i {
            ShareItem::Share(s) => (*x, *s),
            ShareItem::Unavailable => unreachable!(),
        })
        .collect();
    assert!(!check_invalid(&f.committee, &env, &shares, any_payload));
    // A forged share fails its commitment, so an Invalid claim built on it is rejected.
    let mut forged = shares.clone();
    forged[0].1[0] ^= 1;
    assert!(!check_invalid(&f.committee, &env, &forged, any_payload));
    // Wrong share count or repeated positions are rejected.
    assert!(!check_invalid(&f.committee, &env, &shares[..1], any_payload));
    assert!(!check_invalid(&f.committee, &env, &[shares[0], shares[0]], any_payload));
}

#[test]
fn whitelist_hook_rejection_is_invalid() {
    // The node's predicate (4.8); here: reject payloads starting with 0x6A (RegisterKemKey).
    let deny = |p: &[u8]| p.first() != Some(&0x6A);
    let f = Fixture::new(4);
    let k = [0x10; 32];
    let env = f.encrypt(&k, &[0x6A, 1, 2]);
    assert_eq!(check_valid(&f.committee, &env, &k, deny), Err(Reject::NotAllowed));
    let r = f.responses(&env);
    let Some(Verdict::Invalid { shares }) = resolve(&f.committee, &env, &r, deny) else {
        panic!("expected Invalid");
    };
    assert!(check_invalid(&f.committee, &env, &shares, deny));
    for v in all_verdicts(&f, &env, deny) {
        assert!(matches!(v, Verdict::Invalid { .. }));
    }
}

// ---------------------------------------------------------------- x is the position

#[test]
fn x_coordinate_is_committee_position_not_validator_index() {
    let f = Fixture::new(7);
    // The id_com order differs from Validator.index order in this fixture.
    let positions: Vec<u8> = f
        .validators
        .iter()
        .map(|v| f.committee.position_of(&v.id_com).unwrap())
        .collect();
    assert!(positions.iter().enumerate().any(|(i, p)| usize::from(*p) != i + 1));
    let mut sorted: Vec<[u8; 32]> = f.validators.iter().map(|v| v.id_com).collect();
    sorted.sort();
    for v in &f.validators {
        let p = f.committee.position_of(&v.id_com).unwrap();
        assert_eq!(usize::from(p), sorted.iter().position(|id| *id == v.id_com).unwrap() + 1);
    }

    let env = f.encrypt(&[0x99; 32], b"x");
    for v in &f.validators {
        let p = f.committee.position_of(&v.id_com).unwrap();
        assert!(matches!(decrypt_share(&f.committee, p, &v.dk, &env).unwrap(), ShareItem::Share(_)));
        let by_index = (v.index + 1) as u8;
        if by_index != p {
            assert_eq!(
                decrypt_share(&f.committee, by_index, &v.dk, &env).unwrap(),
                ShareItem::Unavailable,
                "validator.index must not open an entry"
            );
        }
    }
    // Responses labelled with Validator.index + 1 do not count as valid shares.
    let mislabelled: Vec<_> = f
        .validators
        .iter()
        .map(|v| {
            let p = f.committee.position_of(&v.id_com).unwrap();
            ((v.index + 1) as u8, decrypt_share(&f.committee, p, &v.dk, &env).unwrap())
        })
        .collect();
    let correct = f.responses(&env);
    assert!(matches!(resolve(&f.committee, &env, &correct, any_payload), Some(Verdict::Valid { .. })));
    assert_ne!(
        resolve(&f.committee, &env, &mislabelled, any_payload),
        resolve(&f.committee, &env, &correct, any_payload)
    );
}

// ---------------------------------------------------------------- F1

/// n = 4, t = 2: a proposer holding the shares cannot make an honest envelope Undecryptable
/// with f = 1 "cannot decrypt" answers (or a forged share) in any quorum response set.
#[test]
fn f_byzantine_answers_cannot_make_honest_envelope_undecryptable() {
    for n in [4, 7] {
        let f = Fixture::new(n);
        let k = [0x5C; 32];
        let env = f.encrypt(&k, b"honest");
        let honest = f.responses(&env);
        let faulty = max_faulty(n);
        for size in quorum_size(n)..=n {
            for set in subsets(n, size) {
                for bad in subsets(set.len(), faulty.min(set.len())) {
                    for forge in [false, true] {
                        let r: Vec<_> = set
                            .iter()
                            .enumerate()
                            .map(|(j, i)| {
                                let (x, item) = honest[*i];
                                if !bad.contains(&j) {
                                    (x, item)
                                } else if forge {
                                    (x, ShareItem::Share([0xEE; 32]))
                                } else {
                                    (x, ShareItem::Unavailable)
                                }
                            })
                            .collect();
                        assert!(!check_undecryptable(&f.committee, &env, &r), "n {n}");
                        assert_eq!(
                            resolve(&f.committee, &env, &r, any_payload),
                            Some(Verdict::Valid { k, payload: b"honest".to_vec() })
                        );
                    }
                }
            }
        }
        // Explicit n = 4 case from N2's regression list: 1 Unavailable + 2 shares.
        if n == 4 {
            let r = vec![(1, ShareItem::Unavailable), honest[1], honest[2]];
            assert!(!check_undecryptable(&f.committee, &env, &r));
        }
    }
}

/// Two responses for the same position cannot make up a quorum. With n = 4 three
/// distinct positions are a quorum; positions {1, 1, 2} are only two.
#[test]
fn duplicate_position_responses_do_not_form_a_quorum() {
    let f = Fixture::new(4);
    let env = f.encrypt(&[8; 32], b"p");
    let u = ShareItem::Unavailable;
    assert!(check_undecryptable(&f.committee, &env, &[(1, u), (2, u), (3, u)]));
    assert!(!check_undecryptable(&f.committee, &env, &[(1, u), (1, u), (2, u)]));
    assert!(!check_undecryptable(&f.committee, &env, &[(1, u), (2, u), (2, u), (2, u)]));
    // The proposer path refuses such a set as well.
    assert_eq!(resolve(&f.committee, &env, &[(1, u), (1, u), (2, u)], any_payload), None);
}

/// An `Invalid` claim whose x-coordinates repeat is rejected, even when every share
/// matches its commitment.
#[test]
fn invalid_with_repeated_x_coordinate_is_rejected() {
    let f = Fixture::new(7); // t = 3
    let k = [0x31; 32];
    let mut env = f.encrypt(&k, b"p");
    env.body[0] ^= 1; // a genuinely invalid envelope
    let r = f.responses(&env);
    let s = |i: usize| match r[i].1 {
        ShareItem::Share(s) => (r[i].0, s),
        ShareItem::Unavailable => unreachable!(),
    };
    assert!(check_invalid(&f.committee, &env, &[s(0), s(1), s(2)], any_payload));
    assert!(!check_invalid(&f.committee, &env, &[s(0), s(0), s(1)], any_payload));
    assert!(!check_invalid(&f.committee, &env, &[s(1), s(0), s(1)], any_payload));
}

/// `Invalid` shares are canonical. The same valid shares in a different order are
/// rejected, and `resolve` emits them in strictly increasing position order, even when the
/// responses arrive out of order.
#[test]
fn invalid_shares_must_be_in_increasing_position_order() {
    let f = Fixture::new(7); // t = 3
    let k = [0x32; 32];
    let mut env = f.encrypt(&k, b"p");
    env.body[0] ^= 1;
    let mut r = f.responses(&env);
    let s = |i: usize| match r[i].1 {
        ShareItem::Share(s) => (r[i].0, s),
        ShareItem::Unavailable => unreachable!(),
    };
    assert!(check_invalid(&f.committee, &env, &[s(0), s(2), s(4)], any_payload));
    assert!(!check_invalid(&f.committee, &env, &[s(2), s(0), s(4)], any_payload));
    assert!(!check_invalid(&f.committee, &env, &[s(0), s(4), s(2)], any_payload));
    r.reverse();
    let Some(Verdict::Invalid { shares }) = resolve(&f.committee, &env, &r, any_payload) else {
        panic!("expected Invalid");
    };
    assert!(shares.windows(2).all(|w| w[0].0 < w[1].0), "{:?}", shares.iter().map(|s| s.0).collect::<Vec<_>>());
    assert!(check_invalid(&f.committee, &env, &shares, any_payload));
}

#[test]
fn undecryptable_needs_quorum_and_distinct_responders() {
    let f = Fixture::new(4);
    let env = f.encrypt(&[1; 32], b"p");
    let u = ShareItem::Unavailable;
    // Below quorum: not Undecryptable even with no shares.
    assert!(!check_undecryptable(&f.committee, &env, &[(1, u), (2, u)]));
    // Repeated responder or position outside 1..=n.
    assert!(!check_undecryptable(&f.committee, &env, &[(1, u), (1, u), (2, u)]));
    assert!(!check_undecryptable(&f.committee, &env, &[(0, u), (1, u), (2, u)]));
    assert!(!check_undecryptable(&f.committee, &env, &[(1, u), (2, u), (5, u)]));
    // A quorum of Unavailable answers (more than f of them) does yield Undecryptable.
    assert!(check_undecryptable(&f.committee, &env, &[(1, u), (2, u), (3, u)]));
}

/// n = 3: one tampered entry leaves 2 < t = 3 valid shares,
/// so the only verdict is Undecryptable.
#[test]
fn n3_tampered_entry_is_undecryptable() {
    let f = Fixture::new(3);
    let env = f.encrypt(&[3; 32], b"p");
    let e = tampered(&env, 1, 1);
    let r = f.responses(&e);
    assert!(check_undecryptable(&f.committee, &e, &r));
    assert_eq!(resolve(&f.committee, &e, &r, any_payload), Some(Verdict::Undecryptable));
}

// ---------------------------------------------------------------- committee_root (F7)

#[test]
fn envelope_for_another_committee_is_rejected() {
    let current = Fixture::new(4);
    let k = [0x21; 32];
    for other in [
        Fixture::with(4, GENESIS, CHAIN_ID, PERIOD, 1),     // different members
        Fixture::with(4, GENESIS, CHAIN_ID, PERIOD + 1, 0), // keys of the next period
        Fixture::with(5, GENESIS, CHAIN_ID, PERIOD, 0),     // member added
        Fixture::with(4, [0; 32], CHAIN_ID, PERIOD, 0),     // other genesis (testnet reset)
    ] {
        let env = other.encrypt(&k, b"p");
        assert_eq!(check_envelope(&current.committee, &env), Err(Error::WrongCommitteeRoot));
        assert!(matches!(check_valid(&current.committee, &env, &k, any_payload), Err(Reject::Envelope(_))));
        assert!(decrypt_share(&current.committee, 1, current.dk_at(1), &env).is_err());
        assert!(!check_undecryptable(&current.committee, &env, &[(1, ShareItem::Unavailable), (2, ShareItem::Unavailable), (3, ShareItem::Unavailable)]));
        assert_eq!(resolve(&current.committee, &env, &[], any_payload), None);
    }
    // Same members, other chain.
    let other_chain = Fixture::with(4, GENESIS, CHAIN_ID + 1, PERIOD, 0);
    let env = other_chain.encrypt(&k, b"p");
    assert_eq!(check_envelope(&current.committee, &env), Err(Error::WrongChain));

    // Relabelling the header with the current root does not help: hdr changes, so no share
    // opens and the re-encapsulation differs.
    let mut env = Fixture::with(4, GENESIS, CHAIN_ID, PERIOD, 1).encrypt(&k, b"p");
    env.header.committee_root = current.committee.root();
    assert!(check_envelope(&current.committee, &env).is_ok());
    assert!(current.responses(&env).iter().all(|(_, i)| *i == ShareItem::Unavailable));
    assert!(check_valid(&current.committee, &env, &k, any_payload).is_err());
}

#[test]
fn committee_construction_rules() {
    let f = Fixture::new(3);
    let mut members = f.committee.members().to_vec();
    // Order of input does not matter.
    members.reverse();
    assert_eq!(Committee::new(GENESIS, CHAIN_ID, members.clone()).unwrap().root(), f.committee.root());
    // Duplicate id_com.
    let mut dup = members.clone();
    dup.push(members[0].clone());
    assert_eq!(Committee::new(GENESIS, CHAIN_ID, dup).err(), Some(Error::DuplicateMember));
    // FIPS 203 7.2 input check: a coefficient >= q.
    let mut bad = members.clone();
    bad[0].ek[0] = 0xFF;
    bad[0].ek[1] = 0x0F;
    assert_eq!(Committee::new(GENESIS, CHAIN_ID, bad).err(), Some(Error::InvalidEncapsKey));
    assert_eq!(Committee::new(GENESIS, CHAIN_ID, vec![]).err(), Some(Error::CommitteeSize));
    let many: Vec<Member> = (0..65u8)
        .map(|i| Member { id_com: [i; 32], signing_pubkey: vec![], ek: members[0].ek, key_period: 0 })
        .collect();
    assert_eq!(Committee::new(GENESIS, CHAIN_ID, many).err(), Some(Error::CommitteeSize));
}

#[test]
fn check_encapsulation_key_is_the_fips_203_input_check() {
    let f = Fixture::new(3);
    let ek = f.committee.members()[0].ek;
    assert!(check_encapsulation_key(&ek).is_ok());
    // A coefficient >= q fails, as in Committee::new.
    let mut bad = ek;
    bad[0] = 0xFF;
    bad[1] = 0x0F;
    assert_eq!(check_encapsulation_key(&bad).err(), Some(Error::InvalidEncapsKey));
}

// ---------------------------------------------------------------- 4.1 encoding injectivity

#[test]
fn domain_tags_are_distinct_and_prefix_free() {
    // tag(·) = u8 length ‖ ASCII makes the encodings prefix-free even where the labels are
    // not ("ace/te/v1/order" is a prefix of "ace/te/v1/order-key").
    assert!(TAG_ORDER_KEY.starts_with(TAG_ORDER) && TAG_ENVELOPES.starts_with(TAG_ENVELOPE));
    let tags: Vec<Vec<u8>> = ALL_TAGS.iter().map(|l| tag(l)).collect();
    for (i, a) in tags.iter().enumerate() {
        assert!(ALL_TAGS[i].is_ascii());
        assert_eq!(usize::from(a[0]), ALL_TAGS[i].len());
        for (j, b) in tags.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
            }
        }
    }
}

proptest! {
    #[test]
    fn header_encoding_is_injective(
        a in (any::<u32>(), any::<[u8; 32]>(), any::<[u8; 32]>(), any::<u64>(), any::<u8>()),
        b in (any::<u32>(), any::<[u8; 32]>(), any::<[u8; 32]>(), any::<u64>(), any::<u8>()),
    ) {
        let ha = Header { chain_id: a.0, committee_root: a.1, payer: a.2, nonce: a.3, size_bucket: a.4 };
        let hb = Header { chain_id: b.0, committee_root: b.1, payer: b.2, nonce: b.3, size_bucket: b.4 };
        prop_assert_eq!(Header::decode(&ha.encode()), ha);
        prop_assert_eq!(ha.encode() == hb.encode(), ha == hb);
    }

    #[test]
    fn padding_is_injective(
        a in proptest::collection::vec(any::<u8>(), 0..508),
        b in proptest::collection::vec(any::<u8>(), 0..508),
    ) {
        let pa = pad_payload(&a, 0).unwrap();
        prop_assert_eq!(pa.len(), 512);
        prop_assert_eq!(unpad_payload(&pa), Some(a.as_slice()));
        prop_assert_eq!(pa == pad_payload(&b, 0).unwrap(), a == b);
    }
}

#[test]
fn field_boundary_shifts_give_distinct_inputs() {
    // Trailing zero moved from padding into the payload.
    assert_ne!(pad_payload(b"ab", 0).unwrap(), pad_payload(b"ab\0", 0).unwrap());
    // Non-canonical paddings are refused, so a body cannot carry two readings.
    let mut p = pad_payload(b"ab", 0).unwrap();
    p[100] = 1;
    assert_eq!(unpad_payload(&p), None);
    let mut p = pad_payload(b"ab", 0).unwrap();
    p[..4].copy_from_slice(&509u32.to_be_bytes());
    assert_eq!(unpad_payload(&p), None);

    // A byte moved between chain_id and the root, or between the nonce and the bucket.
    let mut root = [0u8; 32];
    root[0] = 2;
    let h = |chain_id, committee_root, nonce, size_bucket| Header { chain_id, committee_root, payer: [0; 32], nonce, size_bucket };
    assert_ne!(h(1, root, 0, 0).encode(), h(0x0102, [0; 32], 0, 0).encode());
    assert_ne!(h(0, [0; 32], 1, 0).encode(), h(0, [0; 32], 0, 1).encode());
    assert_ne!(kem_context(&[0; 32], 1, 0x0200_0000_0000_0000), kem_context(&[0; 32], 0x0102, 0));
    assert_ne!(
        kem_register_signing_message(&[0; 32], 1, 0x0200_0000_0000_0000, &[0; 32], &[0; EK_LEN]),
        kem_register_signing_message(&[0; 32], 0x0102, 0, &[0; 32], &[0; EK_LEN])
    );
    assert!(kem_register_signing_message(&GENESIS, 1, 2, &[0; 32], &[0; EK_LEN]).starts_with(&tag(TAG_SIG_KEM_REGISTER)));
    assert_ne!(
        kem_register_signing_message(&GENESIS, 1, 2, &[0; 32], &[0; EK_LEN]),
        kem_register_signing_message(&[0; 32], 1, 2, &[0; 32], &[0; EK_LEN])
    );
    // encrypted_root carries the count; material hash binds both parts.
    assert_ne!(encrypted_root(&[]), encrypted_root(&[[0; 32]]));
    assert_ne!(material_hash(b"a", &[0; 32]), material_hash(b"b", &[0; 32]));
    assert_ne!(envelope_hash(b"x"), envelope_hash(b"y"));

    // Response items: Share(s) versus Unavailable followed by bytes of s.
    let s = [0u8; 32];
    let one = response_signing_message(1, 2, &[3; 32], 5, &[ShareItem::Share(s)]);
    let two = response_signing_message(1, 2, &[3; 32], 5, &[ShareItem::Unavailable; 2]);
    assert_ne!(one, two);
    assert_ne!(
        response_signing_message(1, 2, &[3; 32], 5, &[ShareItem::Unavailable]),
        response_signing_message(1, 2, &[3; 32], 6, &[])
    );

    // Envelope signature input: the last entry moved into the body.
    let f = Fixture::new(3);
    let env = f.encrypt(&[4; 32], b"p");
    let mut shifted = env.clone();
    let last = shifted.entries.pop().unwrap();
    let mut body = last.encode().to_vec();
    body.extend_from_slice(&shifted.body);
    shifted.body = body;
    assert_ne!(env.signing_message(), shifted.signing_message());
    assert!(env.signing_message().starts_with(&tag(TAG_SIG_ENVELOPE)));

    // committee_root binds genesis_hash, chain_id, members, keys and key periods.
    let mut stale = f.committee.members().to_vec();
    stale[0].key_period += 1;
    let mut other_sig = f.committee.members().to_vec();
    other_sig[0].signing_pubkey.push(0);
    let roots = [
        f.committee.root(),
        Fixture::with(3, [0; 32], CHAIN_ID, PERIOD, 0).committee.root(),
        Fixture::with(3, GENESIS, CHAIN_ID + 1, PERIOD, 0).committee.root(),
        Fixture::with(3, GENESIS, CHAIN_ID, PERIOD + 1, 0).committee.root(),
        Fixture::with(3, GENESIS, CHAIN_ID, PERIOD, 9).committee.root(),
        Committee::new(GENESIS, CHAIN_ID, stale).unwrap().root(),
        Committee::new(GENESIS, CHAIN_ID, other_sig).unwrap().root(),
    ];
    for i in 0..roots.len() {
        for j in i + 1..roots.len() {
            assert_ne!(roots[i], roots[j]);
        }
    }
}

// ---------------------------------------------------------------- 4.7 ordering

#[test]
fn ordering_seed_uses_envelope_hash_order() {
    let a = ([1u8; 32], [0xA1u8; 32]);
    let b = ([2u8; 32], [0xB2u8; 32]);
    let c = ([3u8; 32], [0xC3u8; 32]);
    let s = ordering_seed(10, &[a, b, c]);
    assert_eq!(ordering_seed(10, &[c, a, b]), s);
    assert_eq!(ordering_seed(10, &[b, c, a]), s);
    assert_ne!(ordering_seed(11, &[a, b, c]), s);
    // Swapping which envelope carries which k changes the seed.
    assert_ne!(ordering_seed(10, &[(a.0, b.1), (b.0, a.1), c]), s);

    let txs = [([9u8; 32], 7), ([8u8; 32], 1), ([9u8; 32], 5), ([8u8; 32], 0), ([9u8; 32], 6)];
    let order = execution_order(&s, &txs);
    assert_eq!(order.len(), txs.len());
    // One payer's envelopes are consecutive and in nonce order.
    let payers: Vec<_> = order.iter().map(|i| txs[*i].0).collect();
    let first = payers[0];
    let split = payers.iter().position(|p| *p != first).unwrap();
    assert!(payers[split..].iter().all(|p| *p != first));
    for w in order.windows(2) {
        if txs[w[0]].0 == txs[w[1]].0 {
            assert!(txs[w[0]].1 < txs[w[1]].1);
        }
    }
}
