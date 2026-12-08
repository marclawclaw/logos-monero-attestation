//! RandomX proof-of-work checking, through the reference C++ library.
//!
//! Host only: a light-mode RandomX hash costs far more than a LEZ program's
//! cycle budget, so inside LEZ this would have to be native node code.

use std::{cell::RefCell, vec::Vec};

use randomx_rs::{RandomXCache, RandomXFlag, RandomXVM};

use crate::{chain::PowVerifier, difficulty::check_pow, Hash};

/// A RandomX verifier in light mode, caching the VM for the last seed.
#[derive(Default)]
pub struct RandomX {
    vm: RefCell<Option<(Hash, RandomXVM)>>,
}

impl RandomX {
    /// A verifier with no cached seed.
    pub fn new() -> Self {
        Self::default()
    }

    /// The RandomX hash of `blob` under `seed_hash`.
    pub fn hash(&self, seed_hash: &Hash, blob: &[u8]) -> Option<Hash> {
        let mut vm = self.vm.borrow_mut();
        if vm.as_ref().map(|(s, _)| s) != Some(seed_hash) {
            let flags = RandomXFlag::get_recommended_flags();
            let cache = RandomXCache::new(flags, seed_hash).ok()?;
            *vm = Some((*seed_hash, RandomXVM::new(flags, Some(cache), None).ok()?));
        }
        let out: Vec<u8> = vm.as_ref()?.1.calculate_hash(blob).ok()?;
        out.try_into().ok()
    }
}

impl PowVerifier for RandomX {
    fn verify(&self, seed_hash: &Hash, pow_blob: &[u8], difficulty: u128) -> bool {
        self.hash(seed_hash, pow_blob).is_some_and(|h| check_pow(&h, difficulty))
    }
}
