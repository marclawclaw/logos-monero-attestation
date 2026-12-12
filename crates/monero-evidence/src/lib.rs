//! Monero evidence checks, for programs that judge what happened on Monero
//! without trusting the party that submits the evidence:
//!
//! * [`tx`]: a transaction, given as its pruned bytes and the hash of its
//!   prunable part, parsed into the fields a verifier reads (key images,
//!   output keys, encrypted amounts, commitments, fee, transaction public keys).
//! * [`payment`]: a payment proof. The holder of the transaction secret key `r`
//!   shows, without revealing it, that an output pays a given address and what
//!   amount it carries; the proof is bound to a message.
//! * [`key_image`]: a key image correctness proof, in the format of the signed
//!   key images that `wallet2` exports (`export_key_images`).
//! * [`message`]: Monero's message signatures (`sign_message`, version 2).
//! * [`merkle`] and [`block`]: a proof that a transaction is in a block.
//! * [`keys`]: addresses, networks and point and scalar decoding.
//!
//! Whether that block is on Monero's main chain is the light client's
//! question: see `monero-lightclient`, which re-exports this crate.
//!
//! The crate is `no_std` (with `alloc`) so that it can run inside a RISC Zero
//! guest. `sim` adds builders for synthetic transactions and wallets, for
//! tests and demos.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]

extern crate alloc;

pub mod block;
mod error;
pub mod key_image;
pub mod keys;
pub mod merkle;
pub mod message;
pub mod payment;
#[cfg(feature = "sim")]
pub mod sim;
pub mod tx;
mod util;

pub use error::Error;

/// A 32-byte hash, point or scalar encoding.
pub type Hash = [u8; 32];

/// One XMR in atomic units (piconero).
pub const PICONERO_PER_XMR: u64 = 1_000_000_000_000;
