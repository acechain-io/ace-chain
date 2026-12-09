//! Shamir secret sharing of a 32-byte secret over GF(2^8), byte by byte.
//!
//! The field is GF(2)[X] / (X^8 + X^4 + X^3 + X + 1) (the AES polynomial). Multiplication
//! has no lookup tables and no branches or memory accesses that depend on the operands.
//! The x-coordinates are public committee positions 1..=n, never 0.

use crate::SECRET_LEN;

/// Constant-time multiplication in GF(2^8).
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut r = 0u8;
    for _ in 0..8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & carry);
        b >>= 1;
    }
    r
}

/// Multiplicative inverse as `a^254` (fixed exponent, so the sequence of operations is
/// independent of `a`). Returns 0 for 0; callers only invert non-zero differences of
/// distinct positions.
pub(crate) fn inv(a: u8) -> u8 {
    // 254 = 0b1111_1110.
    let a2 = mul(a, a);
    let a4 = mul(a2, a2);
    let a8 = mul(a4, a4);
    let a16 = mul(a8, a8);
    let a32 = mul(a16, a16);
    let a64 = mul(a32, a32);
    let a128 = mul(a64, a64);
    mul(
        mul(mul(a2, a4), mul(a8, a16)),
        mul(mul(a32, a64), a128),
    )
}

/// Evaluates `f(x) = coeffs[0] + coeffs[1] x + ... ` byte-wise (Horner).
pub(crate) fn eval(coeffs: &[[u8; SECRET_LEN]], x: u8) -> [u8; SECRET_LEN] {
    let mut acc = [0u8; SECRET_LEN];
    for c in coeffs.iter().rev() {
        for (a, cb) in acc.iter_mut().zip(c.iter()) {
            *a = mul(*a, x) ^ cb;
        }
    }
    acc
}

/// Lagrange interpolation at 0. The positions must be distinct and non-zero; the caller checks.
pub(crate) fn interpolate_at_zero(points: &[(u8, [u8; SECRET_LEN])]) -> [u8; SECRET_LEN] {
    let mut out = [0u8; SECRET_LEN];
    for (i, (xi, yi)) in points.iter().enumerate() {
        // l_i(0) = prod_{j != i} x_j / (x_j - x_i); subtraction is XOR.
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, (xj, _)) in points.iter().enumerate() {
            if i != j {
                num = mul(num, *xj);
                den = mul(den, *xj ^ *xi);
            }
        }
        let li = mul(num, inv(den));
        for (o, y) in out.iter_mut().zip(yi.iter()) {
            *o ^= mul(li, *y);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mul_reference(a: u8, b: u8) -> u8 {
        // Plain shift-and-add with branches, used only as a test oracle.
        let (mut a, mut b, mut r) = (a as u16, b as u16, 0u16);
        while b != 0 {
            if b & 1 == 1 {
                r ^= a;
            }
            a <<= 1;
            if a & 0x100 != 0 {
                a ^= 0x11B;
            }
            b >>= 1;
        }
        r as u8
    }

    #[test]
    fn mul_matches_reference_on_all_pairs() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), mul_reference(a, b));
            }
        }
        // AES test value: {57} x {83} = {c1}.
        assert_eq!(mul(0x57, 0x83), 0xC1);
    }

    #[test]
    fn inverse_of_every_non_zero_element() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a = {a}");
        }
        assert_eq!(inv(0), 0);
    }
}
