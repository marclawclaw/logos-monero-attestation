//! The RandomX step machine as `zxmr_monero`'s [`StepMachine`], for the
//! attestation's disputes (feature `fraud-proof`).
//!
//! It lives here rather than in `zxmr-monero` so that the attestation's
//! dispute core stays independent of any machine (it is tested with a toy
//! one) and does not pull RandomX into every user of `zxmr-monero`; the
//! attestation guest enables this feature to settle disputes. The machine
//! needs nothing from the chain but what the trait passes: the claim's seed
//! key, the cache commitments, the header's hashing blob and the witness.

use zxmr_monero::{
    fraud::{CacheCommit, Root, StepMachine},
    Error, Hash,
};

use crate::{commit, witness::verified_step};

/// RandomX light mode with Monero's parameters, as a step machine over
/// [`crate::commit`]'s roots and [`crate::witness`]'s witnesses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RandomX;

impl StepMachine for RandomX {
    fn id(&self) -> Hash {
        commit::machine_id()
    }

    fn cache_start(&self, key: &Hash) -> Root {
        commit::cache_start(key).expect("a 32-byte key")
    }

    fn cache_end(&self, cache: &CacheCommit) -> Root {
        commit::cache_end(&cache.root, &cache.programs)
    }

    fn hash_start(&self, cache: &CacheCommit, blob: &[u8]) -> Root {
        commit::hash_start(&cache.root, &cache.programs, blob)
    }

    fn hash_end(&self, r: &Hash) -> Root {
        commit::hash_end(r)
    }

    fn step(&self, root: &Root, witness: &[u8]) -> Result<Root, Error> {
        verified_step(root, witness).map_err(|_| Error::BadWitness)
    }
}
