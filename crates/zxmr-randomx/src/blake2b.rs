//! Blake2b (RFC 7693, unkeyed) and RandomX's `Blake2Generator`.

use borsh::{BorshDeserialize, BorshSerialize};

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let m: [u64; 16] = core::array::from_fn(|i| u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().expect("8")));
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for s in &SIGMA {
        let mut g = |a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        };
        g(0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// An incremental Blake2b hash with an output of 1 to 64 bytes.
#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    t: u128,
    buf: [u8; 128],
    len: usize,
    out_len: usize,
}

impl Blake2b {
    /// A hash producing `out_len` bytes (1 to 64).
    pub fn new(out_len: usize) -> Self {
        assert!((1..=64).contains(&out_len), "Blake2b output is 1 to 64 bytes");
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ out_len as u64;
        Self { h, t: 0, buf: [0; 128], len: 0, out_len }
    }

    /// Absorb `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            // The last block is compressed in `finalize`, so only compress a
            // full buffer once more data arrives.
            if self.len == 128 {
                self.t += 128;
                compress(&mut self.h, &self.buf, self.t, false);
                self.len = 0;
            }
            let take = (128 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
        }
    }

    /// Write the digest into `out`, which must be `out_len` bytes long.
    pub fn finalize(mut self, out: &mut [u8]) {
        assert_eq!(out.len(), self.out_len, "output length");
        self.t += self.len as u128;
        self.buf[self.len..].fill(0);
        compress(&mut self.h, &self.buf, self.t, true);
        let mut bytes = [0u8; 64];
        for (i, w) in self.h.iter().enumerate() {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        out.copy_from_slice(&bytes[..self.out_len]);
    }
}

/// Blake2b of `input`, with an output as long as `out`.
pub fn blake2b(out: &mut [u8], input: &[u8]) {
    let mut h = Blake2b::new(out.len());
    h.update(input);
    h.finalize(out);
}

/// Blake2b-512.
pub fn hash512(input: &[u8]) -> [u8; 64] {
    let mut out = [0; 64];
    blake2b(&mut out, input);
    out
}

/// Blake2b-256.
pub fn hash256(input: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    blake2b(&mut out, input);
    out
}

/// Argon2's variable-length hash `H'` (`blake2b_long`), for outputs over 64
/// bytes.
pub fn blake2b_long(out: &mut [u8], input: &[u8]) {
    debug_assert!(out.len() > 64);
    let mut h = Blake2b::new(64);
    h.update(&(out.len() as u32).to_le_bytes());
    h.update(input);
    let mut v = [0u8; 64];
    h.finalize(&mut v);
    out[..32].copy_from_slice(&v[..32]);
    let mut pos = 32;
    while out.len() - pos > 64 {
        let prev = v;
        blake2b(&mut v, &prev);
        out[pos..pos + 32].copy_from_slice(&v[..32]);
        pos += 32;
    }
    blake2b(&mut out[pos..], &v);
}

/// RandomX's `Blake2Generator`: a byte stream from a seed (at most 60 bytes),
/// refilled by hashing its 64-byte buffer in place.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Blake2Generator {
    data: [u8; 64],
    index: u8,
}

/// The longest seed a [`Blake2Generator`] reads; longer seeds are truncated.
pub const GENERATOR_MAX_SEED: usize = 60;

impl Blake2Generator {
    /// A generator for `seed` and `nonce`.
    pub fn new(seed: &[u8], nonce: u32) -> Self {
        let mut data = [0u8; 64];
        let n = seed.len().min(GENERATOR_MAX_SEED);
        data[..n].copy_from_slice(&seed[..n]);
        data[60..].copy_from_slice(&nonce.to_le_bytes());
        Self { data, index: 64 }
    }

    fn check_data(&mut self, needed: usize) {
        if self.index as usize + needed > 64 {
            let prev = self.data;
            blake2b(&mut self.data, &prev);
            self.index = 0;
        }
    }

    /// The next byte.
    pub fn get_byte(&mut self) -> u8 {
        self.check_data(1);
        let b = self.data[self.index as usize];
        self.index += 1;
        b
    }

    /// The next four bytes, little-endian.
    pub fn get_u32(&mut self) -> u32 {
        self.check_data(4);
        let i = self.index as usize;
        self.index += 4;
        u32::from_le_bytes(self.data[i..i + 4].try_into().expect("4"))
    }
}

/// Argon2's BlaMka G function on four words.
#[inline(always)]
fn blamka_g(v: &mut [u64; 128], a: usize, b: usize, c: usize, d: usize) {
    #[inline(always)]
    fn f(x: u64, y: u64) -> u64 {
        x.wrapping_add(y).wrapping_add(2u64.wrapping_mul(x & 0xFFFF_FFFF).wrapping_mul(y & 0xFFFF_FFFF))
    }
    v[a] = f(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// Argon2's round `BLAKE2_ROUND_NOMSG` on the 16 words at indices `i`.
#[inline(always)]
pub(crate) fn blamka_round(v: &mut [u64; 128], i: [usize; 16]) {
    blamka_g(v, i[0], i[4], i[8], i[12]);
    blamka_g(v, i[1], i[5], i[9], i[13]);
    blamka_g(v, i[2], i[6], i[10], i[14]);
    blamka_g(v, i[3], i[7], i[11], i[15]);
    blamka_g(v, i[0], i[5], i[10], i[15]);
    blamka_g(v, i[1], i[6], i[11], i[12]);
    blamka_g(v, i[2], i[7], i[8], i[13]);
    blamka_g(v, i[3], i[4], i[9], i[14]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> alloc::string::String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    #[test]
    fn rfc7693_abc() {
        assert_eq!(
            hex(&hash512(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn incremental_matches_one_shot_across_block_edges() {
        let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        for len in [0, 1, 127, 128, 129, 255, 256, 257, 1000] {
            let mut h = Blake2b::new(64);
            for chunk in data[..len].chunks(37) {
                h.update(chunk);
            }
            let mut a = [0; 64];
            h.finalize(&mut a);
            assert_eq!(a, hash512(&data[..len]), "{len}");
        }
        // The empty-input digest, from the RFC's reference implementation.
        assert_eq!(
            hex(&hash512(b"")),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
    }
}
