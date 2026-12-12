//! Commitments to the step machine's states: the 32-byte roots a dispute
//! bisects over.
//!
//! A running state's root is
//!
//! ```text
//! SHA-256("zXMR RandomX state v1" || programs || cache root || scratchpad root || borsh(small state))
//! ```
//!
//! * the **small state** is the [`State`] without its superscalar programs
//!   (its `superscalar` field empty);
//! * **programs** commits to the superscalar programs ([`programs_hash`]): a
//!   hash chain over the programs generated so far in the cache part, the
//!   cache's eight in the hash part;
//! * the **cache root** and **scratchpad root** are the [`crate::merkle`]
//!   roots of the two regions (depth 22 and 15).
//!
//! Halted states have canonical roots of their own, which only carry the
//! result: [`cache_end`] (the cache root and the programs hash) and
//! [`hash_end`] (`R`). The step into a halted state returns that root, and a
//! halted root steps to itself. Start roots ([`cache_start`],
//! [`hash_start`]) need no memory work: the regions they start from are
//! zero, whose roots are constants, or the cache a claim commits to.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::{
    argon2::{ARGON_BLOCKS, ARGON_PASSES, ARGON_SALT},
    machine::{CACHE_ACCESSES, FILL_CHUNK_LINES, HASH_CHUNK_LINES, MAX_KEY_LEN},
    memory::{CACHE_LINES, LINE_SIZE, SCRATCHPAD_LINES},
    merkle::{empty_root, Hash, CACHE_DEPTH, LEAF_IV, NODE_IV, SCRATCHPAD_DEPTH},
    superscalar::{self, SUPERSCALAR_LATENCY},
    vm::{PROGRAM_COUNT, PROGRAM_ITERATIONS, PROGRAM_SIZE},
    State,
};

/// A root committing to a state of the step machine.
pub type Root = [u8; 32];

/// The version of the commitments and the witness format. Part of
/// [`machine_id`]: bump it with any change to how a step runs or is
/// committed.
pub const VERSION: &[u8] = b"zXMR RandomX step machine v2";

const STATE_TAG: &[u8] = b"zXMR RandomX state v1";
const CACHE_END_TAG: &[u8] = b"zXMR RandomX cache end v1";
const HASH_END_TAG: &[u8] = b"zXMR RandomX hash end v1";
const PROGRAMS_TAG: &[u8] = b"zXMR RandomX programs v1";

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The programs hash before any program: the start of the chain.
pub fn programs_start() -> Hash {
    sha256(&[PROGRAMS_TAG])
}

/// The programs hash after one more program: `SHA-256(tag || h || borsh(program))`.
pub fn programs_next(h: &Hash, program: &superscalar::Program) -> Hash {
    sha256(&[PROGRAMS_TAG, h, &borsh::to_vec(program).expect("encodes")])
}

/// The hash chain over `programs`, in order: what a cache commits to for its
/// eight superscalar programs.
pub fn programs_hash(programs: &[superscalar::Program]) -> Hash {
    programs.iter().fold(programs_start(), |h, p| programs_next(&h, p))
}

/// The root of a running state. `state.superscalar` must be empty: the
/// programs are committed by `programs`.
pub fn state_root(state: &State, programs: &Hash, cache: &Hash, scratchpad: &Hash) -> Root {
    assert!(state.superscalar.is_empty(), "the programs are committed apart");
    let small = borsh::to_vec(state).expect("encodes");
    sha256(&[STATE_TAG, programs, cache, scratchpad, &small])
}

/// The root of the cache part's start for seed key `key` (at most
/// [`MAX_KEY_LEN`] bytes; `None` if longer): both regions zero, no program
/// yet.
pub fn cache_start(key: &[u8]) -> Option<Root> {
    let state = State::cache(key)?;
    Some(state_root(&state, &programs_start(), &empty_root(CACHE_DEPTH), &empty_root(SCRATCHPAD_DEPTH)))
}

/// The halted root ending a cache part: the cache's Merkle root and its
/// programs hash.
pub fn cache_end(cache: &Hash, programs: &Hash) -> Root {
    sha256(&[CACHE_END_TAG, cache, programs])
}

/// The root of the hash part's start for `input` from the cache committed by
/// `cache` (Merkle root) and `programs` (programs hash): a zero scratchpad.
pub fn hash_start(cache: &Hash, programs: &Hash, input: &[u8]) -> Root {
    state_root(&State::hash_start(input), programs, cache, &empty_root(SCRATCHPAD_DEPTH))
}

/// The halted root ending a hash part with the RandomX hash `r`.
pub fn hash_end(r: &[u8; 32]) -> Root {
    sha256(&[HASH_END_TAG, r])
}

/// The machine's id: SHA-256 of [`VERSION`] and its constants, the
/// RandomX parameters, the chunk sizes and the tree hash's initial states.
pub fn machine_id() -> Hash {
    let mut c: Vec<u8> = Vec::new();
    for x in [
        ARGON_BLOCKS,
        ARGON_PASSES,
        CACHE_ACCESSES as u32,
        SUPERSCALAR_LATENCY as u32,
        PROGRAM_SIZE as u32,
        PROGRAM_ITERATIONS,
        PROGRAM_COUNT as u32,
        CACHE_LINES,
        SCRATCHPAD_LINES,
        LINE_SIZE as u32,
        FILL_CHUNK_LINES,
        HASH_CHUNK_LINES,
        CACHE_DEPTH,
        SCRATCHPAD_DEPTH,
        MAX_KEY_LEN as u32,
    ] {
        c.extend_from_slice(&x.to_le_bytes());
    }
    c.extend_from_slice(ARGON_SALT);
    for w in LEAF_IV.iter().chain(&NODE_IV) {
        c.extend_from_slice(&w.to_le_bytes());
    }
    sha256(&[VERSION, &c])
}
