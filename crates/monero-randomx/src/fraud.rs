//! The RandomX step machine as `monero_lightclient`'s [`StepMachine`], for the
//! attestation's disputes (feature `fraud-proof`).
//!
//! It lives here rather than in `monero-lightclient` so that the attestation's
//! dispute core stays independent of any machine (it is tested with a toy
//! one) and does not pull RandomX into every user of `monero-lightclient`; the
//! attestation guest enables this feature to settle disputes. The machine
//! needs nothing from the chain but what the trait passes: the claim's seed
//! key, the cache commitments, the header's hashing blob, the witness, and
//! for a loop end the superscalar programs the cache claim stores.

use monero_lightclient::{
    fraud::{CacheCommit, Root, StepMachine},
    Error, Hash,
};

use alloc::vec::Vec;

use crate::{
    commit,
    superscalar::Program,
    witness::{programs_well_formed, verified_step},
};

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

    /// The programs are the borsh of the eight `superscalar::Program`s, as a
    /// cache part generates them: well formed, and hashing to
    /// `cache.programs` ([`commit::programs_hash`]).
    fn check_programs(&self, cache: &CacheCommit, programs: &[u8]) -> Result<(), Error> {
        let p: Vec<Program> = borsh::from_slice(programs).map_err(|_| Error::BadPrograms)?;
        if !programs_well_formed(&p) || commit::programs_hash(&p) != cache.programs {
            return Err(Error::BadPrograms);
        }
        Ok(())
    }

    /// A loop end reads the programs stored with the cache claim, decoding
    /// them as [`StepMachine::check_programs`] checked them.
    fn step<'p>(&self, root: &Root, witness: &[u8], programs: &dyn Fn() -> Option<&'p [u8]>) -> Result<Root, Error> {
        verified_step(root, witness, || programs().and_then(|p| borsh::from_slice::<Vec<Program>>(p).ok()))
            .map_err(|_| Error::BadWitness)
    }
}
