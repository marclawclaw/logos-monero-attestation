//! 256-bit intermediates for 128-bit fixed-point arithmetic.

/// `a * b` as `(high, low)`.
pub fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    const M: u128 = u64::MAX as u128;
    let (a1, a0) = (a >> 64, a & M);
    let (b1, b0) = (b >> 64, b & M);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 64) + (p01 & M) + (p10 & M);
    (p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64), (p00 & M) | (mid << 64))
}

/// `(hi * 2^128 + lo) / d` and the remainder, for `hi < d`.
pub fn div_wide(hi: u128, lo: u128, d: u128) -> (u128, u128) {
    debug_assert!(hi < d);
    let mut rem = hi;
    let mut q: u128 = 0;
    for i in (0..128).rev() {
        let top = rem >> 127;
        rem = (rem << 1) | ((lo >> i) & 1);
        q <<= 1;
        if top == 1 || rem >= d {
            rem = rem.wrapping_sub(d);
            q |= 1;
        }
    }
    (q, rem)
}

/// `a * b / d`, rounded down or up; `None` if `d` is zero or the result overflows.
pub fn mul_div(a: u128, b: u128, d: u128, round_up: bool) -> Option<u128> {
    if d == 0 {
        return None;
    }
    let (hi, lo) = mul_wide(a, b);
    if hi >= d {
        return None;
    }
    let (q, rem) = div_wide(hi, lo, d);
    if round_up && rem != 0 {
        q.checked_add(1)
    } else {
        Some(q)
    }
}

#[cfg(test)]
mod tests {
    use super::mul_div;

    #[test]
    fn matches_narrow_arithmetic() {
        for (a, b, d) in [(7u128, 9u128, 4u128), (1 << 100, 1 << 27, 3), (u128::MAX, 1, 1), (10, 10, 7), (0, 5, 3)] {
            if let Some(p) = a.checked_mul(b) {
                assert_eq!(mul_div(a, b, d, false), Some(p / d));
                assert_eq!(mul_div(a, b, d, true), Some(p.div_ceil(d)));
            }
        }
        assert_eq!(mul_div(u128::MAX, u128::MAX, u128::MAX, false), Some(u128::MAX));
        assert_eq!(mul_div(u128::MAX, 2, 1, false), None);
        assert_eq!(mul_div(1, 1, 0, false), None);
        // 2^200 / 2^80 = 2^120.
        assert_eq!(mul_div(1 << 100, 1 << 100, 1 << 80, false), Some(1 << 120));
    }
}
