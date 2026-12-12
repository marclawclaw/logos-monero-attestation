//! Monero evidence checks for the zXMR bridge.
//!
//! Everything a LEZ program needs to judge what happened on Monero, without
//! trusting the party that submits the evidence:
//!
//! * [`tx`]: a transaction, given as its pruned bytes and the hash of its
//!   prunable part, parsed into the fields the bridge reads (key images,
//!   output keys, encrypted amounts, commitments, fee, transaction public keys).
//! * [`payment`]: a payment proof. The holder of the transaction secret key `r`
//!   shows, without revealing it, that an output pays a given address and what
//!   amount it carries; the proof is bound to a message.
//! * [`key_image`]: a key image correctness proof, in the format of the signed
//!   key images that `wallet2` exports (`export_key_images`).
//! * [`merkle`] and [`block`]: a proof that a transaction is in a block.
//! * [`chain`]: a header-chain light client that tracks the heaviest chain from
//!   a trusted checkpoint, checking linkage, difficulty, timestamps and (through
//!   a [`chain::PowVerifier`]) RandomX proof of work.
//! * [`attestation`]: the light client as a state attestation, with its
//!   config and stall history; [`fraud`]: its optimistic headers, settled by
//!   bisection disputes over a RandomX step machine.
//!
//! The crate is `no_std` (with `alloc`) so that it can run inside a RISC Zero
//! guest. The `randomx` feature adds a host-only RandomX verifier; `sim` adds
//! builders for synthetic transactions and chains, for tests and demos.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]

extern crate alloc;

pub mod attestation;
pub mod block;
pub mod chain;
pub mod difficulty;
mod error;
pub mod fraud;
pub mod key_image;
pub mod keys;
pub mod merkle;
pub mod message;
pub mod payment;
#[cfg(feature = "randomx")]
pub mod randomx;
#[cfg(feature = "sim")]
pub mod sim;
pub mod store;
pub mod tx;
mod util;
pub mod wide;

pub use error::Error;

/// A 32-byte hash, point or scalar encoding.
pub type Hash = [u8; 32];

/// One XMR in atomic units (piconero).
pub const PICONERO_PER_XMR: u64 = 1_000_000_000_000;
