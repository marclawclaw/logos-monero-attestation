//! Single AES rounds and RandomX's AES generators and hash (`aes_hash.cpp`).
//!
//! A 128-bit value is four little-endian 32-bit words, word 0 holding bytes
//! 0 to 3, as in an x86 `xmm` register. A 512-bit state is four of them.

/// A 128-bit AES state or round key.
pub type Block = [u32; 4];
/// Four AES lanes: the 512-bit state of the generators and the hash.
pub type State4 = [Block; 4];

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Multiplication in GF(2^8) modulo the AES polynomial.
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

const fn inverse_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

/// `T[x]`: bytes `(c0·S[x], c1·S[x], c2·S[x], c3·S[x])`, little-endian.
const fn table(sbox: &[u8; 256], c: [u8; 4]) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = sbox[i];
        t[i] = gmul(s, c[0]) as u32
            | (gmul(s, c[1]) as u32) << 8
            | (gmul(s, c[2]) as u32) << 16
            | (gmul(s, c[3]) as u32) << 24;
        i += 1;
    }
    t
}

/// `soft_aes.cpp`'s `lutEnc0` and `lutDec0`; tables 1 to 3 are rotations.
const ENC: [u32; 256] = table(&SBOX, [2, 1, 1, 3]);
const DEC: [u32; 256] = table(&inverse_sbox(), [14, 9, 13, 11]);

#[inline(always)]
fn b(w: u32, i: u32) -> usize {
    ((w >> (8 * i)) & 0xff) as usize
}

/// One AES encryption round, as x86 `aesenc`: ShiftRows, SubBytes,
/// MixColumns, then XOR with `key`.
#[inline]
pub fn aesenc(s: Block, key: Block) -> Block {
    let t = |c0: u32, c1: u32, c2: u32, c3: u32| {
        ENC[b(c0, 0)] ^ ENC[b(c1, 1)].rotate_left(8) ^ ENC[b(c2, 2)].rotate_left(16) ^ ENC[b(c3, 3)].rotate_left(24)
    };
    [
        t(s[0], s[1], s[2], s[3]) ^ key[0],
        t(s[1], s[2], s[3], s[0]) ^ key[1],
        t(s[2], s[3], s[0], s[1]) ^ key[2],
        t(s[3], s[0], s[1], s[2]) ^ key[3],
    ]
}

/// One AES decryption round, as x86 `aesdec`: InvShiftRows, InvSubBytes,
/// InvMixColumns, then XOR with `key`.
#[inline]
pub fn aesdec(s: Block, key: Block) -> Block {
    let t = |c0: u32, c1: u32, c2: u32, c3: u32| {
        DEC[b(c0, 0)] ^ DEC[b(c1, 1)].rotate_left(8) ^ DEC[b(c2, 2)].rotate_left(16) ^ DEC[b(c3, 3)].rotate_left(24)
    };
    [
        t(s[0], s[3], s[2], s[1]) ^ key[0],
        t(s[1], s[0], s[3], s[2]) ^ key[1],
        t(s[2], s[1], s[0], s[3]) ^ key[2],
        t(s[3], s[2], s[1], s[0]) ^ key[3],
    ]
}

/// A block from `rx_set_int_vec_i128(i3, i2, i1, i0)` arguments, so the
/// constants below read as in the reference.
const fn v(i3: u32, i2: u32, i1: u32, i0: u32) -> Block {
    [i0, i1, i2, i3]
}

const HASH_1R_STATE: State4 = [
    v(0xd7983aad, 0xcc82db47, 0x9fa856de, 0x92b52c0d),
    v(0xace78057, 0xf59e125a, 0x15c7b798, 0x338d996e),
    v(0xe8a07ce4, 0x5079506b, 0xae62c7d0, 0x6a770017),
    v(0x7e994948, 0x79a10005, 0x07ad828d, 0x630a240c),
];
const HASH_1R_XKEY0: Block = v(0x06890201, 0x90dc56bf, 0x8b24949f, 0xf6fa8389);
const HASH_1R_XKEY1: Block = v(0xed18f99b, 0xee1043c6, 0x51f4e03c, 0x61b263d1);

const GEN_1R_KEYS: State4 = [
    v(0xb4f44917, 0xdbb5552b, 0x62716609, 0x6daca553),
    v(0x0da1dc4e, 0x1725d378, 0x846a710d, 0x6d7caf07),
    v(0x3e20e345, 0xf4c0794f, 0x9f947ec6, 0x3f1262f1),
    v(0x49169154, 0x16314c88, 0xb1ba317c, 0x6aef8135),
];

const GEN_4R_KEYS: [Block; 8] = [
    v(0x99e5d23f, 0x2f546d2b, 0xd1833ddb, 0x6421aadd),
    v(0xa5dfcde5, 0x06f79d53, 0xb6913f55, 0xb20e3450),
    v(0x171c02bf, 0x0aa4679f, 0x515e7baf, 0x5c3ed904),
    v(0xd8ded291, 0xcd673785, 0xe78f5d08, 0x85623763),
    v(0x229effb4, 0x3d518b6d, 0xe3d6a7a6, 0xb5826f73),
    v(0xb272b7d2, 0xe9024d4e, 0x9c10b3d9, 0xc7566bf3),
    v(0xf63befa7, 0x2ba9660a, 0xf765a38b, 0xf273c9e7),
    v(0xc0b0762d, 0x0c06d1fd, 0x915839de, 0x7a7cd609),
];

/// A 512-bit state from 64 bytes.
pub fn state_from_bytes(bytes: &[u8; 64]) -> State4 {
    core::array::from_fn(|i| {
        core::array::from_fn(|j| u32::from_le_bytes(bytes[16 * i + 4 * j..][..4].try_into().expect("4")))
    })
}

/// 64 bytes from a 512-bit state.
pub fn state_to_bytes(s: &State4) -> [u8; 64] {
    let mut out = [0u8; 64];
    for i in 0..4 {
        for j in 0..4 {
            out[16 * i + 4 * j..][..4].copy_from_slice(&s[i][j].to_le_bytes());
        }
    }
    out
}

/// `AesGenerator1R`: advance `state` by one round per lane and return the
/// next 64 bytes of output (the new state).
pub fn fill_1r(state: &mut State4) -> [u8; 64] {
    let k = &GEN_1R_KEYS;
    state[0] = aesdec(state[0], k[0]);
    state[1] = aesenc(state[1], k[1]);
    state[2] = aesdec(state[2], k[2]);
    state[3] = aesenc(state[3], k[3]);
    state_to_bytes(state)
}

/// `AesGenerator4R`: fill `out` (a multiple of 64 bytes) from `state`, which
/// is not written back.
pub fn fill_4r(state: &State4, out: &mut [u8]) {
    debug_assert!(out.len().is_multiple_of(64));
    let k = &GEN_4R_KEYS;
    let mut s = *state;
    for chunk in out.as_chunks_mut::<64>().0 {
        for r in 0..4 {
            s[0] = aesdec(s[0], k[r]);
            s[1] = aesenc(s[1], k[r]);
            s[2] = aesdec(s[2], k[r + 4]);
            s[3] = aesenc(s[3], k[r + 4]);
        }
        chunk.copy_from_slice(&state_to_bytes(&s));
    }
}

/// The initial state of `AesHash1R`.
pub const fn hash_1r_init() -> State4 {
    HASH_1R_STATE
}

/// `AesHash1R`: absorb 64 bytes.
pub fn hash_1r_absorb(state: &mut State4, line: &[u8; 64]) {
    let x = state_from_bytes(line);
    state[0] = aesenc(state[0], x[0]);
    state[1] = aesdec(state[1], x[1]);
    state[2] = aesenc(state[2], x[2]);
    state[3] = aesdec(state[3], x[3]);
}

/// `AesHash1R`: the two final rounds; returns the 64-byte hash.
pub fn hash_1r_finish(state: &State4) -> [u8; 64] {
    let mut s = *state;
    for k in [HASH_1R_XKEY0, HASH_1R_XKEY1] {
        s[0] = aesenc(s[0], k);
        s[1] = aesdec(s[1], k);
        s[2] = aesenc(s[2], k);
        s[3] = aesdec(s[3], k);
    }
    state_to_bytes(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_match_the_reference() {
        // First entries of soft_aes.cpp's lutEnc0, lutEnc1, lutDec0, lutDec1.
        assert_eq!(ENC[0], 0xa56363c6);
        assert_eq!(ENC[1].rotate_left(8), 0x7c7cf884);
        assert_eq!(DEC[0], 0x50a7f451);
        assert_eq!(DEC[1].rotate_left(8), 0x65417e53);
    }

    #[test]
    fn aes_generator_1r_vector() {
        // RandomX tests.cpp, "AesGenerator1R".
        let mut seed = [0u8; 64];
        let hex = b"6c19536eb2de31b6c0065f7f116e86f960d8af0c57210a6584c3237b9d064dc7";
        for i in 0..32 {
            seed[i] = u8::from_str_radix(core::str::from_utf8(&hex[2 * i..2 * i + 2]).unwrap(), 16).unwrap();
        }
        let mut s = state_from_bytes(&seed);
        let out = fill_1r(&mut s);
        let want = b"fa89397dd6ca422513aeadba3f124b5540324c4ad4b6db434394307a17c833ab";
        for i in 0..32 {
            assert_eq!(out[i], u8::from_str_radix(core::str::from_utf8(&want[2 * i..2 * i + 2]).unwrap(), 16).unwrap());
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn rounds_match_aes_ni() {
        extern crate std;
        use core::arch::x86_64::*;
        if !std::is_x86_feature_detected!("aes") {
            return;
        }
        let mut x = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..10_000 {
            let s: Block = [next() as u32, next() as u32, next() as u32, next() as u32];
            let k: Block = [next() as u32, next() as u32, next() as u32, next() as u32];
            #[target_feature(enable = "aes")]
            fn go(s: Block, k: Block) -> (Block, Block) {
                let (mut enc, mut dec) = ([0u32; 4], [0u32; 4]);
                // SAFETY: unaligned 16-byte loads and stores of 16-byte arrays.
                unsafe {
                    let sv = _mm_loadu_si128(s.as_ptr().cast());
                    let kv = _mm_loadu_si128(k.as_ptr().cast());
                    _mm_storeu_si128(enc.as_mut_ptr().cast(), _mm_aesenc_si128(sv, kv));
                    _mm_storeu_si128(dec.as_mut_ptr().cast(), _mm_aesdec_si128(sv, kv));
                }
                (enc, dec)
            }
            // SAFETY: AES-NI is present (checked above).
            let (enc, dec) = unsafe { go(s, k) };
            assert_eq!(aesenc(s, k), enc);
            assert_eq!(aesdec(s, k), dec);
        }
    }
}
