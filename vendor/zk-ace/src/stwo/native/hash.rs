use stwo::core::fields::m31::M31;

use crate::stwo::types::ELEMENTS_PER_HASH;

/// Poseidon2 permutation over Mersenne-31, width 16, and the sponge built on it.
///
/// This is the Plonky3 / Horizen Labs instance:
/// `p = 2^31 - 1`, `t = 16`, `α = 5`, `R_F = 8`, `R_P = 14`.
/// Round constants are the Grain-LFSR output
/// `field_type=1, alpha=5, n=31, t=16, R_F=8, R_P=14`
/// (`poseidon2/generate_constants.py --field mersenne31 --width 16`), as
/// shipped in Plonky3's `default_mersenne31_poseidon2_16`.
/// The external linear layer is the Poseidon2 `MDSMat4` light matrix and is
/// also applied once before the first round. The internal diagonal is the
/// published Mersenne-31 width-16 vector
/// `[-2, 1, 2, 4, 8, 16, 32, 64, 2^7, 2^8, 2^10, 2^12, 2^13, 2^14, 2^15, 2^16]`.
/// See Grassi, Khovratovich, Schofnegger, IACR ePrint 2023/323, Table 1
/// `(n, t, d) = (31, 16, 5)`.
///
/// Sponge: rate 8, capacity 8, `capacity[0]` = input length, `capacity[1]` =
/// relation tag, digest = the rate half after the final permutation.
pub const STATE_WIDTH: usize = 16;
pub const RATE: usize = 8;
pub const CAPACITY: usize = 8;
pub const FULL_ROUNDS_BEGIN: usize = 4;
pub const PARTIAL_ROUNDS: usize = 14;
pub const FULL_ROUNDS_END: usize = 4;
pub const TOTAL_ROUNDS: usize = FULL_ROUNDS_BEGIN + PARTIAL_ROUNDS + FULL_ROUNDS_END;

// ── Relation tags ─────────────────────────────────────────────────────────
//
// Every sponge hash on the chain names its relation in capacity element 1.
// This is the only domain separation: no caller prepends a domain element to
// the rate. Values
// must stay pairwise distinct; `relation_tags_are_distinct` checks them.

/// ZK-ACE identity commitment `id_com` (also the native identity id).
pub const TAG_ID_COM: M31 = M31(0x5a4b_0101);
/// ZK-ACE derivation (`target`).
pub const TAG_DERIVE: M31 = M31(0x5a4b_0102);
/// ZK-ACE authorization (`auth`, `rp_com`).
pub const TAG_AUTH: M31 = M31(0x5a4b_0103);
/// HFI Pay identity salt derived from REV.
pub const TAG_HFI_ID_SALT: M31 = M31(0x5a4b_0201);
/// HFI Pay claim circuit identity commitment.
pub const TAG_HFI_CLAIM_IDENTITY: M31 = M31(0x5a4b_0202);
/// HFI Pay claim circuit authorization commitment.
pub const TAG_HFI_CLAIM_AUTH: M31 = M31(0x5a4b_0203);
/// HFI Pay claim transcript digest.
pub const TAG_HFI_CLAIM_TRANSCRIPT: M31 = M31(0x5a4b_0204);

/// Base of the private-note tags: the tag of protocol domain `d`
/// (`ace_private_note::poseidon::Domain`) is `TAG_PRIVATE_NOTE_BASE + d`.
pub const TAG_PRIVATE_NOTE_BASE: u32 = 0x5a4b_0300;
/// Highest private-note domain number.
pub const PRIVATE_NOTE_MAX_DOMAIN: u32 = 17;

/// Tag of private-note protocol domain `domain` (1..=17).
pub const fn private_note_tag(domain: u32) -> M31 {
    assert!(domain >= 1 && domain <= PRIVATE_NOTE_MAX_DOMAIN);
    M31(TAG_PRIVATE_NOTE_BASE + domain)
}

/// Every registered tag, for the uniqueness check.
pub fn relation_tags() -> Vec<M31> {
    let mut tags = vec![
        TAG_ID_COM,
        TAG_DERIVE,
        TAG_AUTH,
        TAG_HFI_ID_SALT,
        TAG_HFI_CLAIM_IDENTITY,
        TAG_HFI_CLAIM_AUTH,
        TAG_HFI_CLAIM_TRANSCRIPT,
    ];
    tags.extend((1..=PRIVATE_NOTE_MAX_DOMAIN).map(private_note_tag));
    tags
}

/// Internal diffusion diagonal, including `-2 = p - 2` in the first coordinate.
pub const INTERNAL_DIAG: [u32; STATE_WIDTH] = [
    0x7FFF_FFFD,
    1,
    2,
    4,
    8,
    16,
    32,
    64,
    128,
    256,
    1024,
    4096,
    8192,
    16384,
    32768,
    65536,
];

pub const RC_EXTERNAL_INITIAL: [[u32; STATE_WIDTH]; FULL_ROUNDS_BEGIN] = [
    [
        0x768bab52, 0x70e0ab7d, 0x3d266c8a, 0x6da42045, 0x600fef22, 0x41dace6b, 0x64f9bdd4,
        0x5d42d4fe, 0x76b1516d, 0x6fc9a717, 0x70ac4fb6, 0x00194ef6, 0x22b644e2, 0x1f7916d5,
        0x47581be2, 0x2710a123,
    ],
    [
        0x6284e867, 0x018d3afe, 0x5df99ef3, 0x4c1e467b, 0x566f6abc, 0x2994e427, 0x538a6d42,
        0x5d7bf2cf, 0x7fda2dab, 0x0fd854c4, 0x46922fca, 0x3d7763a1, 0x19fd05ca, 0x0a4bbb43,
        0x15075851, 0x3d903d76,
    ],
    [
        0x2d290ff7, 0x40809fa0, 0x59dac6ec, 0x127927a2, 0x6bbf0ea0, 0x0294140f, 0x24742976,
        0x6e84c081, 0x22484f4a, 0x354cae59, 0x0453ffe1, 0x3f47a3cc, 0x0088204e, 0x6066e109,
        0x3b7c4b80, 0x6b55665d,
    ],
    [
        0x3bc4b897, 0x735bf378, 0x508daf42, 0x1884fc2b, 0x7214f24c, 0x7498be0a, 0x1a60e640,
        0x3303f928, 0x29b46376, 0x5c96bb68, 0x65d097a5, 0x1d358e9f, 0x4a9a9017, 0x4724cf76,
        0x347af70f, 0x1e77e59a,
    ],
];

pub const RC_EXTERNAL_FINAL: [[u32; STATE_WIDTH]; FULL_ROUNDS_END] = [
    [
        0x57090613, 0x1fa42108, 0x17bbef50, 0x1ff7e11c, 0x047b24ca, 0x4e140275, 0x4fa086f5,
        0x079b309c, 0x1159bd47, 0x6d37e4e5, 0x075d8dce, 0x12121ca0, 0x7f6a7c40, 0x68e182ba,
        0x5493201b, 0x0444a80e,
    ],
    [
        0x0064f4c6, 0x6467abe6, 0x66975762, 0x2af68f9b, 0x345b33be, 0x1b70d47f, 0x053db717,
        0x381189cb, 0x43b915f8, 0x20df3694, 0x0f459d26, 0x77a0e97b, 0x2f73e739, 0x1876c2f9,
        0x65a0e29a, 0x4cabefbe,
    ],
    [
        0x5abd1268, 0x4d34a760, 0x12771799, 0x69a0c9ac, 0x39091e55, 0x7f611cd0, 0x3af055da,
        0x7ac0bbdf, 0x6e0f3a24, 0x41e3b6f7, 0x49b3756d, 0x568bc538, 0x20c079d8, 0x1701c72c,
        0x7670dc6c, 0x5a439035,
    ],
    [
        0x7c93e00e, 0x561fbb4d, 0x1178907b, 0x02737406, 0x32fb24f1, 0x6323b60a, 0x6ab12418,
        0x42c99cea, 0x155a0b97, 0x53d1c6aa, 0x2bd20347, 0x279b3d73, 0x4f5f3c70, 0x0245af6c,
        0x238359d3, 0x49966a59,
    ],
];

pub const RC_INTERNAL: [u32; PARTIAL_ROUNDS] = [
    0x7f7ec4bf, 0x0421926f, 0x5198e669, 0x34db3148, 0x4368bafd, 0x66685c7f, 0x78d3249a, 0x60187881,
    0x76dad67a, 0x0690b437, 0x1ea95311, 0x40e5369a, 0x38f103fc, 0x1d226a21,
];

#[inline]
pub fn m31_mul(a: M31, b: M31) -> M31 {
    M31::reduce((a.0 as u64) * (b.0 as u64))
}

#[inline]
pub fn m31_add(a: M31, b: M31) -> M31 {
    M31::reduce(a.0 as u64 + b.0 as u64)
}

#[inline]
pub fn sbox(x: M31) -> M31 {
    let x2 = m31_mul(x, x);
    let x4 = m31_mul(x2, x2);
    m31_mul(x4, x)
}

/// Poseidon2 `MDSMat4`: circulant `[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]`.
pub fn apply_mat4(x: &mut [M31; 4]) {
    let t01 = m31_add(x[0], x[1]);
    let t23 = m31_add(x[2], x[3]);
    let t0123 = m31_add(t01, t23);
    let t01123 = m31_add(t0123, x[1]);
    let t01233 = m31_add(t0123, x[3]);
    let x0 = x[0];
    let x2 = x[2];
    x[3] = m31_add(t01233, m31_add(x0, x0));
    x[1] = m31_add(t01123, m31_add(x2, x2));
    x[0] = m31_add(t01123, t01);
    x[2] = m31_add(t01233, t23);
}

/// External linear layer of Poseidon2 for `t = 16`.
pub fn mds_light(state: &mut [M31; STATE_WIDTH]) {
    for chunk_start in (0..STATE_WIDTH).step_by(4) {
        let mut chunk = [
            state[chunk_start],
            state[chunk_start + 1],
            state[chunk_start + 2],
            state[chunk_start + 3],
        ];
        apply_mat4(&mut chunk);
        state[chunk_start..chunk_start + 4].copy_from_slice(&chunk);
    }
    let sums = [
        m31_add(m31_add(state[0], state[4]), m31_add(state[8], state[12])),
        m31_add(m31_add(state[1], state[5]), m31_add(state[9], state[13])),
        m31_add(m31_add(state[2], state[6]), m31_add(state[10], state[14])),
        m31_add(m31_add(state[3], state[7]), m31_add(state[11], state[15])),
    ];
    for (i, slot) in state.iter_mut().enumerate() {
        *slot = m31_add(*slot, sums[i % 4]);
    }
}

/// Internal linear layer `(1 + Diag(v))`.
pub fn internal_linear(state: &mut [M31; STATE_WIDTH]) {
    let mut sum = M31(0);
    for &value in state.iter() {
        sum = m31_add(sum, value);
    }
    for (i, slot) in state.iter_mut().enumerate() {
        let scaled = m31_mul(*slot, M31(INTERNAL_DIAG[i]));
        *slot = m31_add(scaled, sum);
    }
}

/// Round constants laid out as 22 rows of 16 field elements.
/// Partial rounds store the published scalar in coordinate 0 and zeros elsewhere.
pub fn round_constants() -> [[M31; STATE_WIDTH]; TOTAL_ROUNDS] {
    let mut rc = [[M31(0); STATE_WIDTH]; TOTAL_ROUNDS];
    for (round, consts) in RC_EXTERNAL_INITIAL.iter().enumerate() {
        for (i, &c) in consts.iter().enumerate() {
            rc[round][i] = M31(c);
        }
    }
    for (i, &c) in RC_INTERNAL.iter().enumerate() {
        rc[FULL_ROUNDS_BEGIN + i][0] = M31(c);
    }
    let final_base = FULL_ROUNDS_BEGIN + PARTIAL_ROUNDS;
    for (round, consts) in RC_EXTERNAL_FINAL.iter().enumerate() {
        for (i, &c) in consts.iter().enumerate() {
            rc[final_base + round][i] = M31(c);
        }
    }
    rc
}

/// Whether round `round` (0..TOTAL_ROUNDS) applies the S-box to every element.
pub fn is_full_round_idx(round: usize) -> bool {
    round < FULL_ROUNDS_BEGIN || round >= FULL_ROUNDS_BEGIN + PARTIAL_ROUNDS
}

/// One round: add the round constants, apply the S-box, apply the linear layer.
fn apply_round(state: &mut [M31; STATE_WIDTH], round: usize, rc: &[M31; STATE_WIDTH]) {
    if is_full_round_idx(round) {
        for i in 0..STATE_WIDTH {
            state[i] = sbox(m31_add(state[i], rc[i]));
        }
        mds_light(state);
    } else {
        state[0] = sbox(m31_add(state[0], rc[0]));
        internal_linear(state);
    }
}

/// Two-to-one compression for Merkle trees.
///
/// A digest is exactly `ELEMENTS_PER_HASH` elements and the state is twice
/// that, so two children fill it exactly: load them, permute once, take the
/// first half. Running the same job through the sponge costs six permutations
/// instead of one, because it re-frames and re-absorbs data that already fits.
pub fn poseidon2_compress(
    left: &[M31; ELEMENTS_PER_HASH],
    right: &[M31; ELEMENTS_PER_HASH],
) -> [M31; ELEMENTS_PER_HASH] {
    let mut state = [M31(0); STATE_WIDTH];
    state[..ELEMENTS_PER_HASH].copy_from_slice(left);
    state[ELEMENTS_PER_HASH..].copy_from_slice(right);
    poseidon2_permutation(&mut state);
    let mut digest = [M31(0); ELEMENTS_PER_HASH];
    digest.copy_from_slice(&state[..ELEMENTS_PER_HASH]);
    digest
}

/// Every intermediate state of one permutation, for AIR trace generation.
///
/// Returns `TOTAL_ROUNDS + 2` states: the input, the state after the initial
/// external linear layer, then the state after each round. The AIR reads
/// consecutive rows as a transition, so the trace needs each step's boundary
/// rather than only the result.
///
/// Deliberately a separate entry point that ends by agreeing with
/// [`poseidon2_permutation`] - a trace built from a second, drifting copy of
/// the round loop would prove a permutation the chain never computes.
pub fn poseidon2_permutation_trace(input: &[M31; STATE_WIDTH]) -> Vec<[M31; STATE_WIDTH]> {
    let rc = round_constants();
    let mut state = *input;
    let mut states = Vec::with_capacity(TOTAL_ROUNDS + 2);
    states.push(state);
    mds_light(&mut state);
    states.push(state);
    for round in 0..TOTAL_ROUNDS {
        apply_round(&mut state, round, &rc[round]);
        states.push(state);
    }
    states
}

/// One Poseidon2 permutation: the initial external linear layer, then 22 rounds.
pub fn poseidon2_permutation(state: &mut [M31; STATE_WIDTH]) {
    let rc = round_constants();
    mds_light(state);
    for round in 0..TOTAL_ROUNDS {
        apply_round(state, round, &rc[round]);
    }
}

/// The state a sponge starts from: input length and relation tag in the
/// capacity, everything else zero.
pub fn sponge_initial_state(tag: M31, input_len: usize) -> [M31; STATE_WIDTH] {
    let mut state = [M31(0); STATE_WIDTH];
    state[0] = M31(input_len as u32);
    state[1] = tag;
    state
}

/// Shared absorb: returns full sponge state after absorption and final permutation.
fn poseidon2_absorb(tag: M31, inputs: &[M31]) -> [M31; STATE_WIDTH] {
    let mut state = sponge_initial_state(tag, inputs.len());

    let mut rate_idx = 0;
    for &element in inputs.iter() {
        state[CAPACITY + rate_idx] = m31_add(state[CAPACITY + rate_idx], element);
        rate_idx += 1;
        if rate_idx == RATE {
            poseidon2_permutation(&mut state);
            rate_idx = 0;
        }
    }
    poseidon2_permutation(&mut state);
    state
}

/// Poseidon2 sponge hash: absorbs a slice of M31 elements and produces an 8-element digest.
///
/// Sponge construction:
/// - State: [capacity (8) | rate (8)] = 16 elements
/// - capacity[0] = input length, capacity[1] = relation tag
/// - Absorb rate-sized blocks, applying permutation after each
/// - Squeeze the rate half as digest
pub fn poseidon2_hash(tag: M31, inputs: &[M31]) -> [M31; ELEMENTS_PER_HASH] {
    let state = poseidon2_absorb(tag, inputs);
    let mut digest = [M31(0); ELEMENTS_PER_HASH];
    digest.copy_from_slice(&state[CAPACITY..CAPACITY + ELEMENTS_PER_HASH]);
    digest
}

/// Poseidon2 two-output squeeze.
///
/// Returns (out0, out1): out0 = state[CAPACITY..CAPACITY+8] after first permutation,
/// out1 = state[CAPACITY..CAPACITY+8] after a second permutation with no new absorption.
/// This provides two independent 8-element outputs from one sponge instance.
///
/// Used for C2 and C3+C4 optimizations (3-call circuit variant).
pub fn poseidon2_hash_squeeze2(
    tag: M31,
    inputs: &[M31],
) -> ([M31; ELEMENTS_PER_HASH], [M31; ELEMENTS_PER_HASH]) {
    let mut state = poseidon2_absorb(tag, inputs);

    let mut out0 = [M31(0); ELEMENTS_PER_HASH];
    out0.copy_from_slice(&state[CAPACITY..CAPACITY + ELEMENTS_PER_HASH]);

    // Second squeeze: one more permutation, no additional absorption
    poseidon2_permutation(&mut state);
    let mut out1 = [M31(0); ELEMENTS_PER_HASH];
    out1.copy_from_slice(&state[CAPACITY..CAPACITY + ELEMENTS_PER_HASH]);

    (out0, out1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField32;
    use p3_mersenne_31::{default_mersenne31_poseidon2_16, Mersenne31};
    use p3_symmetric::Permutation;

    #[test]
    fn permutation_matches_pinned_plonky3_implementation() {
        let inputs = [
            0, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987,
        ];
        let mut local = inputs.map(M31);
        poseidon2_permutation(&mut local);

        let mut official = inputs.map(Mersenne31::new);
        default_mersenne31_poseidon2_16().permute_mut(&mut official);

        assert_eq!(
            local.map(|element| element.0),
            official.map(|element| element.as_canonical_u32())
        );
    }

    /// Pinned sponge digest for implementations in other languages (the
    /// Portal's `poseidon2M31.ts` checks the same vector).
    #[test]
    fn sponge_digest_matches_the_cross_language_vector() {
        let digest = poseidon2_hash(TAG_ID_COM, &[M31(1), M31(2), M31(3)]);
        assert_eq!(
            digest.map(|element| element.0),
            [965372800, 1018680768, 59130703, 1505882893, 1302686367, 1981011935, 1351097738, 1644768095]
        );
    }

    #[test]
    fn mat4_matches_published_matrix() {
        let x0 = M31(3);
        let x1 = M31(5);
        let x2 = M31(7);
        let x3 = M31(11);
        let mut x = [x0, x1, x2, x3];
        apply_mat4(&mut x);
        let expected = [
            m31_add(
                m31_add(m31_add(m31_mul(M31(2), x0), m31_mul(M31(3), x1)), x2),
                x3,
            ),
            m31_add(
                m31_add(m31_add(x0, m31_mul(M31(2), x1)), m31_mul(M31(3), x2)),
                x3,
            ),
            m31_add(
                m31_add(m31_add(x0, x1), m31_mul(M31(2), x2)),
                m31_mul(M31(3), x3),
            ),
            m31_add(
                m31_add(m31_add(m31_mul(M31(3), x0), x1), x2),
                m31_mul(M31(2), x3),
            ),
        ];
        assert_eq!(x, expected);
    }

    #[test]
    fn the_round_trace_ends_where_the_permutation_ends() {
        // The AIR is proved against the trace, and the chain hashes with the
        // permutation. If these two round loops ever drift, every proof would
        // attest to a permutation nobody computes - and both halves would keep
        // passing their own tests.
        for seed in 0u32..8 {
            let mut input = [M31(0); STATE_WIDTH];
            for (i, slot) in input.iter_mut().enumerate() {
                *slot = M31(seed.wrapping_mul(31).wrapping_add(i as u32) % ((1 << 31) - 1));
            }
            let states = poseidon2_permutation_trace(&input);
            assert_eq!(states.len(), TOTAL_ROUNDS + 2);
            assert_eq!(states[0], input, "the trace must start at its input");
            let mut linear = input;
            mds_light(&mut linear);
            assert_eq!(states[1], linear, "the second state is the initial linear layer");

            let mut expected = input;
            poseidon2_permutation(&mut expected);
            assert_eq!(
                *states.last().unwrap(),
                expected,
                "round-by-round diverged from the permutation"
            );
        }
    }

    #[test]
    fn relation_tags_are_distinct() {
        let tags = relation_tags();
        let unique: std::collections::BTreeSet<u32> = tags.iter().map(|t| t.0).collect();
        assert_eq!(unique.len(), tags.len(), "two relations share a tag");
        assert!(tags.iter().all(|t| t.0 != 0), "tag zero is the untagged sponge");
    }

    #[test]
    fn tags_separate_equal_inputs() {
        let input = [M31(1), M31(2)];
        assert_ne!(poseidon2_hash(TAG_ID_COM, &input), poseidon2_hash(TAG_DERIVE, &input));
        assert_ne!(
            poseidon2_hash(private_note_tag(1), &input),
            poseidon2_hash(private_note_tag(2), &input)
        );
    }

    #[test]
    fn hash_is_deterministic() {
        let a = M31(42);
        let b = M31(123);
        let h1 = poseidon2_hash(TAG_ID_COM, &[a, b]);
        let h2 = poseidon2_hash(TAG_ID_COM, &[a, b]);
        assert_eq!(h1, h2);
    }

    #[test]
    fn different_inputs_produce_different_outputs() {
        let a = M31(1);
        let b = M31(2);
        let h1 = poseidon2_hash(TAG_ID_COM, &[a, b]);
        let h2 = poseidon2_hash(TAG_ID_COM, &[b, a]);
        assert_ne!(h1, h2);
    }

    #[test]
    fn empty_input_hash() {
        let h = poseidon2_hash(TAG_ID_COM, &[]);
        // Even empty input should produce non-trivial output
        assert_ne!(h, [M31(0); ELEMENTS_PER_HASH]);
    }

    #[test]
    fn large_input_hash() {
        let inputs: Vec<M31> = (0..20).map(|i| M31(i + 1)).collect();
        let h = poseidon2_hash(TAG_ID_COM, &inputs);
        assert_ne!(h, [M31(0); ELEMENTS_PER_HASH]);
    }
}
