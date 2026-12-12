//! RandomX light mode, with Monero's parameters, as a step machine.
//!
//! This is stage 1 of `docs/fraud-proofs.md`: RandomX in pure `no_std` Rust,
//! bit-exact with the reference implementation, written so that a run can be
//! cut into small steps. A dispute narrows a run down to one step, which a
//! RISC Zero guest (rv32im, no floating-point unit) then re-executes.
//!
//! * [`machine`]: the [`State`], the [`step`] function and the step kinds.
//! * [`memory`]: the [`Memory`] trait every step reads and writes through,
//!   over 64-byte lines of the cache and the scratchpad, and full in-memory
//!   implementations.
//! * The building blocks, ported from `RandomX/src`: [`softfloat`] (IEEE
//!   doubles in integer code, all four rounding modes), [`aes`],
//!   [`blake2b`], [`argon2`], [`superscalar`] and [`vm`].
//!
//! [`cache`] and [`hash`] run the two parts to completion on full memory.
//!
//! Stage 2, the one-step check:
//!
//! * [`merkle`]: SHA-256 Merkle trees over a region's lines, multiproofs;
//! * [`commit`]: the roots committing to states, start and halted roots, the
//!   machine id;
//! * [`witness`]: the witness format and [`witness::verified_step`], which
//!   the guest runs;
//! * [`prover`]: a run on full memory with trees and checkpoints, which gives
//!   roots and witnesses at any step;
//! * `fraud` (feature `fraud-proof`): the machine as `monero_lightclient`'s
//!   `StepMachine`.

#![no_std]
#![deny(missing_docs)]

extern crate alloc;

pub mod aes;
pub mod argon2;
pub mod blake2b;
pub mod commit;
#[cfg(feature = "fraud-proof")]
pub mod fraud;
pub mod machine;
pub mod memory;
pub mod merkle;
#[cfg(target_has_atomic = "ptr")]
pub mod prover;
pub mod softfloat;
pub mod superscalar;
pub mod vm;
pub mod witness;

use alloc::vec::Vec;

pub use machine::{step, Phase, State, StepKind};
pub use memory::{FullMemory, LightMemory, Line, Memory, Region};
pub use witness::{verified_step, StepError, Witness};

/// How many steps of each kind a run took.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StepCounts([u64; StepKind::ALL.len()]);

impl StepCounts {
    /// Steps of `kind`.
    pub fn get(&self, kind: StepKind) -> u64 {
        self.0[kind as usize]
    }

    /// All steps.
    pub fn total(&self) -> u64 {
        self.0.iter().sum()
    }

    fn add(&mut self, kind: StepKind) {
        self.0[kind as usize] += 1;
    }
}

/// Step `state` until it halts, counting the steps by kind.
pub fn run<M: Memory>(state: &mut State, mem: &mut M) -> StepCounts {
    let mut counts = StepCounts::default();
    while !state.is_halted() {
        counts.add(state.kind());
        step(state, mem);
    }
    counts
}

/// A RandomX cache: the Argon2d memory and the SuperscalarHash programs.
pub struct Cache {
    /// The 256 MiB of cache lines.
    pub memory: Vec<u8>,
    /// The eight SuperscalarHash programs.
    pub programs: Vec<superscalar::Program>,
}

/// Build the cache for `key` (at most [`machine::MAX_KEY_LEN`] bytes) by
/// stepping the cache part. Returns `None` for a longer key.
pub fn cache(key: &[u8]) -> Option<(Cache, StepCounts)> {
    let mut state = State::cache(key)?;
    let mut mem = FullMemory::new();
    let counts = run(&mut state, &mut mem);
    Some((Cache { memory: mem.cache, programs: state.superscalar }, counts))
}

/// The RandomX hash of `input` under `cache`, by stepping the hash part.
pub fn hash(cache: &Cache, input: &[u8]) -> ([u8; 32], StepCounts) {
    let mut state = State::hash(cache.programs.clone(), input);
    let mut mem = LightMemory::new(&cache.memory);
    let counts = run(&mut state, &mut mem);
    (state.result().expect("the hash part halts with a hash"), counts)
}
