//! Argon2d as RandomX uses it to fill its cache (`argon2_core.c`,
//! `argon2_ref.c`): version 0x13, one lane, no secret or associated data,
//! output length 0, salt [`ARGON_SALT`].
//!
//! The memory is [`ARGON_BLOCKS`] blocks of 1 KiB. Block `b` of the run
//! (`0 <= b < ARGON_BLOCKS * ARGON_PASSES`) is block `b % ARGON_BLOCKS` of pass
//! `b / ARGON_BLOCKS`. Blocks 0 and 1 of pass 0 come from the initial hash `H0`;
//! every other block is a function of the previous block and a reference
//! block chosen by the previous block's first word.

use crate::blake2b::{blake2b_long, blamka_round, Blake2b};

/// Argon2 memory, in 1 KiB blocks (`RANDOMX_ARGON_MEMORY`).
pub const ARGON_BLOCKS: u32 = 262_144;
/// Argon2 passes (`RANDOMX_ARGON_ITERATIONS`).
pub const ARGON_PASSES: u32 = 3;
/// Argon2 salt (`RANDOMX_ARGON_SALT`).
pub const ARGON_SALT: &[u8] = b"RandomX\x03";
/// Words in a block.
pub const BLOCK_WORDS: usize = 128;
/// A 1 KiB Argon2 block as 64-bit little-endian words.
pub type Block = [u64; BLOCK_WORDS];

const SYNC_POINTS: u32 = 4;
const SEGMENT: u32 = ARGON_BLOCKS / SYNC_POINTS;
const VERSION: u32 = 0x13;
const ARGON2D: u32 = 0;

/// `H0`, the initial hash of the parameters and `key` (`rxa2_initial_hash`).
pub fn initial_hash(key: &[u8]) -> [u8; 64] {
    let mut h = Blake2b::new(64);
    let fields = [1u32, 0, ARGON_BLOCKS, ARGON_PASSES, VERSION, ARGON2D];
    for f in fields {
        h.update(&f.to_le_bytes());
    }
    h.update(&(key.len() as u32).to_le_bytes());
    h.update(key);
    h.update(&(ARGON_SALT.len() as u32).to_le_bytes());
    h.update(ARGON_SALT);
    h.update(&0u32.to_le_bytes()); // secret length
    h.update(&0u32.to_le_bytes()); // associated data length
    let mut out = [0u8; 64];
    h.finalize(&mut out);
    out
}

/// Block `index` (0 or 1) of the lane: `H'(H0 || index || lane 0)`.
pub fn first_block(h0: &[u8; 64], index: u32) -> Block {
    let mut seed = [0u8; 72];
    seed[..64].copy_from_slice(h0);
    seed[64..68].copy_from_slice(&index.to_le_bytes());
    let mut bytes = [0u8; 1024];
    blake2b_long(&mut bytes, &seed);
    core::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().expect("8")))
}

/// The block before `index` in the lane (wrapping to the last block).
pub const fn previous_index(index: u32) -> u32 {
    if index == 0 {
        ARGON_BLOCKS - 1
    } else {
        index - 1
    }
}

/// The reference block for block `index` of `pass`, from the previous block's
/// first word (`randomx_argon2_index_alpha`, one lane).
pub fn reference_index(pass: u32, index: u32, pseudo_rand: u64) -> u32 {
    let slice = index / SEGMENT;
    let in_segment = index % SEGMENT;
    let area: u32 = if pass == 0 {
        if slice == 0 {
            in_segment - 1
        } else {
            slice * SEGMENT + in_segment - 1
        }
    } else {
        ARGON_BLOCKS - SEGMENT + in_segment - 1
    };
    let mut rel = pseudo_rand & 0xFFFF_FFFF;
    rel = (rel * rel) >> 32;
    rel = area as u64 - 1 - ((area as u64 * rel) >> 32);
    let start = if pass == 0 || slice == SYNC_POINTS - 1 { 0 } else { (slice + 1) * SEGMENT };
    ((start as u64 + rel) % ARGON_BLOCKS as u64) as u32
}

/// Argon2's compression `G`: overwrite `next` with `G(prev, reference)`, or
/// XOR it in (`with_xor`, every pass after the first).
pub fn fill_block(prev: &Block, reference: &Block, next: &mut Block, with_xor: bool) {
    let mut r: Block = core::array::from_fn(|i| reference[i] ^ prev[i]);
    let mut tmp = r;
    if with_xor {
        for (t, n) in tmp.iter_mut().zip(next.iter()) {
            *t ^= n;
        }
    }
    for i in 0..8 {
        let b = 16 * i;
        blamka_round(&mut r, core::array::from_fn(|j| b + j));
    }
    for i in 0..8 {
        let b = 2 * i;
        blamka_round(
            &mut r,
            [
                b,
                b + 1,
                b + 16,
                b + 17,
                b + 32,
                b + 33,
                b + 48,
                b + 49,
                b + 64,
                b + 65,
                b + 80,
                b + 81,
                b + 96,
                b + 97,
                b + 112,
                b + 113,
            ],
        );
    }
    for i in 0..BLOCK_WORDS {
        next[i] = tmp[i] ^ r[i];
    }
}
