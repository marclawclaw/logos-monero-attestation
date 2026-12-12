//! A Monero header-chain light client, and the state attestation a LEZ
//! program runs it as.
//!
//! * [`chain`]: a header-chain light client that tracks the heaviest chain from
//!   a trusted checkpoint, checking linkage, difficulty, timestamps and (through
//!   a [`chain::PowVerifier`]) RandomX proof of work.
//! * [`attestation`]: the light client as a state attestation, with its
//!   config and stall history; [`fraud`]: its optimistic headers, settled by
//!   bisection disputes over a RandomX step machine.
//! * [`store`]: keyed state that a program loads in part, one record per
//!   account, and the dry runs that find which records a message needs.
//! * [`difficulty`]: Monero's difficulty algorithm and proof-of-work target.
//!
//! The evidence checks a light client places on its chain (transactions,
//! inclusion, payment and key image proofs) are `monero-evidence`'s. This
//! crate re-exports its modules, [`Error`] and [`Hash`](type@Hash), so a program can
//! depend on this crate alone.
//!
//! The crate is `no_std` (with `alloc`) so that it can run inside a RISC Zero
//! guest. The `randomx` feature adds a host-only RandomX verifier; `sim` adds
//! builders for synthetic transactions and chains, for tests and demos.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]

extern crate alloc;

pub mod attestation;
pub mod chain;
pub mod difficulty;
pub mod fraud;
#[cfg(feature = "randomx")]
pub mod randomx;
#[cfg(feature = "sim")]
pub mod sim;
pub mod store;
mod util;
pub mod wide;

pub use monero_evidence::{block, key_image, keys, merkle, message, payment, tx, Error, Hash, PICONERO_PER_XMR};
