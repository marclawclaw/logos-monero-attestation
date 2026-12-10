//! IEEE-754 binary64 arithmetic in integer code.
//!
//! Values are `u64` bit patterns. Results match x86-64 SSE2 (`addsd`,
//! `subsd`, `mulsd`, `divsd`, `sqrtsd`) bit for bit with flush-to-zero and
//! denormals-are-zero off, in all four rounding modes, including subnormals,
//! infinities and NaNs:
//!
//! * an invalid operation (`inf - inf`, `0 * inf`, `0 / 0`, `inf / inf`,
//!   `sqrt` of a negative number) gives the default NaN `0xFFF8000000000000`;
//! * a NaN operand is returned quieted, the first operand's if both are NaN.
//!
//! RandomX sets flush-to-zero and denormals-are-zero on x86, but its register
//! ranges keep every operation away from NaN and subnormal results (spec
//! 4.6.4), so the IEEE behaviour here gives the same hashes.
//!
//! Each result is computed exactly to at least 64 significant bits plus a
//! sticky bit, then rounded once by [`round_pack`].

/// IEEE-754 rounding modes, numbered as RandomX's `fprc` register (and as the
/// x86 MXCSR rounding-control field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rounding {
    /// Round to nearest, ties to even (`fprc` 0).
    Nearest,
    /// Round toward negative infinity (`fprc` 1).
    Down,
    /// Round toward positive infinity (`fprc` 2).
    Up,
    /// Round toward zero (`fprc` 3).
    Zero,
}

impl Rounding {
    /// The mode for an `fprc` value (only the low two bits are read).
    pub const fn from_fprc(fprc: u8) -> Self {
        match fprc & 3 {
            0 => Rounding::Nearest,
            1 => Rounding::Down,
            2 => Rounding::Up,
            _ => Rounding::Zero,
        }
    }
}

/// The NaN SSE produces for invalid operations.
pub const DEFAULT_NAN: u64 = 0xFFF8_0000_0000_0000;

const SIGN: u64 = 1 << 63;
const EXP_MASK: u64 = 0x7FF << 52;
const FRAC_MASK: u64 = (1 << 52) - 1;
const QUIET: u64 = 1 << 51;

const fn is_nan(x: u64) -> bool {
    x & !SIGN > EXP_MASK
}

const fn is_inf(x: u64) -> bool {
    x & !SIGN == EXP_MASK
}

const fn is_zero(x: u64) -> bool {
    x & !SIGN == 0
}

/// SSE's NaN rule: the first operand if it is a NaN, else the second; quieted.
const fn propagate_nan(a: u64, b: u64) -> u64 {
    if is_nan(a) {
        a | QUIET
    } else {
        b | QUIET
    }
}

/// A finite non-zero value as `(e, m)` with value `m * 2^e`, `m < 2^53`.
const fn unpack(x: u64) -> (i32, u64) {
    let e = ((x >> 52) & 0x7FF) as i32;
    let f = x & FRAC_MASK;
    if e == 0 {
        (-1074, f)
    } else {
        (e - 1075, f | 1 << 52)
    }
}

/// Like [`unpack`], with `m`'s top bit moved to bit 52 (normalising subnormals).
const fn unpack_normal(x: u64) -> (i32, u64) {
    let (e, m) = unpack(x);
    let s = m.leading_zeros() - 11;
    (e - s as i32, m << s)
}

/// `x >> n`, with any bit shifted out ORed into bit 0.
const fn shift_right_jam(x: u64, n: u32) -> u64 {
    if n == 0 {
        x
    } else if n < 64 {
        (x >> n) | ((x << (64 - n)) != 0) as u64
    } else {
        (x != 0) as u64
    }
}

const fn zero(sign: bool) -> u64 {
    (sign as u64) << 63
}

const fn infinity(sign: bool) -> u64 {
    zero(sign) | EXP_MASK
}

/// The result of an overflow: infinity or the largest finite value.
const fn overflow(sign: bool, rm: Rounding) -> u64 {
    let to_inf = match rm {
        Rounding::Nearest => true,
        Rounding::Zero => false,
        Rounding::Down => sign,
        Rounding::Up => !sign,
    };
    if to_inf {
        infinity(sign)
    } else {
        zero(sign) | (EXP_MASK - 1)
    }
}

/// Rounds `m * 2^e` (`m != 0`, bit 0 possibly a sticky bit) to binary64.
const fn round_pack(sign: bool, e: i32, m: u64, rm: Rounding) -> u64 {
    let lz = m.leading_zeros();
    let mut m = m << lz;
    // Biased exponent of the leading bit.
    let mut biased = e - lz as i32 + 63 + 1023;
    if biased >= 0x7FF {
        return overflow(sign, rm);
    }
    if biased <= 0 {
        // Subnormal: align to the fixed exponent of the subnormal range.
        m = shift_right_jam(m, (1 - biased) as u32);
        biased = 0;
    }
    let mant = m >> 11;
    let rest = m & 0x7FF;
    let up = match rm {
        Rounding::Nearest => rest > 0x400 || (rest == 0x400 && mant & 1 == 1),
        Rounding::Down => sign && rest != 0,
        Rounding::Up => !sign && rest != 0,
        Rounding::Zero => false,
    };
    let rounded = mant + up as u64;
    // A normal mantissa carries its implicit bit into the exponent field, so a
    // carry out of rounding moves to the next binade on its own.
    let bits = if biased == 0 { rounded } else { ((biased as u64 - 1) << 52) + rounded };
    if bits >= EXP_MASK {
        return overflow(sign, rm);
    }
    zero(sign) | bits
}

/// `a + b`.
pub const fn add(a: u64, b: u64, rm: Rounding) -> u64 {
    if is_nan(a) || is_nan(b) {
        return propagate_nan(a, b);
    }
    let (sa, sb) = (a >> 63 != 0, b >> 63 != 0);
    if is_inf(a) {
        return if is_inf(b) && sa != sb { DEFAULT_NAN } else { a };
    }
    if is_inf(b) {
        return b;
    }
    if is_zero(a) && is_zero(b) {
        return if sa == sb { a } else { zero(matches!(rm, Rounding::Down)) };
    }
    if is_zero(a) {
        return b;
    }
    if is_zero(b) {
        return a;
    }
    // Ten guard bits: alignment shifts of up to 10 are exact, longer ones jam
    // into bit 0, well below the rounding position.
    let (ea, ma) = unpack(a);
    let (eb, mb) = unpack(b);
    let (ea, ma, eb, mb) = (ea - 10, ma << 10, eb - 10, mb << 10);
    // Order by magnitude: the result takes the larger operand's sign.
    let (ea, ma, eb, mb, sign) =
        if ea < eb || (ea == eb && ma < mb) { (eb, mb, ea, ma, sb) } else { (ea, ma, eb, mb, sa) };
    let mb = shift_right_jam(mb, (ea - eb) as u32);
    if sa == sb {
        round_pack(sign, ea, ma + mb, rm)
    } else {
        let m = ma - mb;
        if m == 0 {
            return zero(matches!(rm, Rounding::Down));
        }
        round_pack(sign, ea, m, rm)
    }
}

/// `a - b`.
pub const fn sub(a: u64, b: u64, rm: Rounding) -> u64 {
    if is_nan(a) || is_nan(b) {
        return propagate_nan(a, b);
    }
    add(a, b ^ SIGN, rm)
}

/// `a * b`.
pub const fn mul(a: u64, b: u64, rm: Rounding) -> u64 {
    if is_nan(a) || is_nan(b) {
        return propagate_nan(a, b);
    }
    let sign = (a ^ b) >> 63 != 0;
    if is_inf(a) || is_inf(b) {
        return if is_zero(a) || is_zero(b) { DEFAULT_NAN } else { infinity(sign) };
    }
    if is_zero(a) || is_zero(b) {
        return zero(sign);
    }
    let (ea, ma) = unpack(a);
    let (eb, mb) = unpack(b);
    let p = ma as u128 * mb as u128;
    let lz = p.leading_zeros();
    let p = p << lz;
    let m = (p >> 64) as u64 | (p as u64 != 0) as u64;
    round_pack(sign, ea + eb + 64 - lz as i32, m, rm)
}

/// `a / b`.
pub const fn div(a: u64, b: u64, rm: Rounding) -> u64 {
    if is_nan(a) || is_nan(b) {
        return propagate_nan(a, b);
    }
    let sign = (a ^ b) >> 63 != 0;
    if is_inf(a) {
        return if is_inf(b) { DEFAULT_NAN } else { infinity(sign) };
    }
    if is_inf(b) {
        return zero(sign);
    }
    if is_zero(b) {
        return if is_zero(a) { DEFAULT_NAN } else { infinity(sign) };
    }
    if is_zero(a) {
        return zero(sign);
    }
    let (ea, ma) = unpack_normal(a);
    let (eb, mb) = unpack_normal(b);
    let mut e = ea - eb;
    let mut rem = ma;
    if rem < mb {
        rem <<= 1;
        e -= 1;
    }
    // Long division: mb <= rem < 2 mb, so the quotient's top bit is bit 63.
    let mut q = 0u64;
    let mut i = 0;
    while i < 64 {
        q <<= 1;
        if rem >= mb {
            rem -= mb;
            q |= 1;
        }
        rem <<= 1;
        i += 1;
    }
    round_pack(sign, e - 63, q | (rem != 0) as u64, rm)
}

/// `sqrt(a)`.
pub const fn sqrt(a: u64, rm: Rounding) -> u64 {
    if is_nan(a) {
        return a | QUIET;
    }
    if is_zero(a) {
        return a;
    }
    if a >> 63 != 0 {
        return DEFAULT_NAN;
    }
    if is_inf(a) {
        return a;
    }
    let (e, m) = unpack_normal(a);
    let (e, m) = if e & 1 != 0 { (e - 1, m << 1) } else { (e, m) };
    // Integer square root of m * 2^72 (< 2^126): a root in [2^62, 2^63).
    let mut rem = (m as u128) << 72;
    let mut root: u128 = 0;
    let mut bit: u128 = 1 << 126;
    while bit != 0 {
        if rem >= root + bit {
            rem -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    round_pack(false, (e - 72) / 2, root as u64 | (rem != 0) as u64, rm)
}

/// The double nearest an `i32` (always exact).
pub const fn from_i32(x: i32) -> u64 {
    if x == 0 {
        return 0;
    }
    let mag = x.unsigned_abs() as u64;
    let top = 63 - mag.leading_zeros();
    let frac = (mag << (52 - top)) & FRAC_MASK;
    zero(x < 0) | ((top as u64 + 1023) << 52) | frac
}
