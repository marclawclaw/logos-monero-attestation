//! A header-chain light client for Monero.
//!
//! The client starts from a trusted checkpoint of consecutive blocks and
//! accepts any header that extends a known one, provided it follows the
//! consensus rules a header can be checked against on its own:
//!
//! * it links to a known parent;
//! * its timestamp is at least the median of the previous 60 blocks;
//! * its difficulty is recomputed from the previous 735 blocks; and
//! * its RandomX hash meets that difficulty (checked by a [`PowVerifier`]).
//!
//! The heaviest chain (by cumulative difficulty) is the main chain; a heavier
//! fork reorganises it. Transaction validity and the miner transaction are not
//! checked, so the client assumes an honest majority of hash power, and the
//! future-timestamp limit is not checked because there is no trusted clock.

use alloc::{collections::BTreeMap, vec::Vec};

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::{
    block::{hash_block, InclusionProof},
    difficulty::{next_difficulty, DIFFICULTY_BLOCKS_COUNT},
    Error, Hash,
};

/// The first hard fork version that uses RandomX.
pub const RANDOMX_HARD_FORK: u8 = 12;
/// Blocks per RandomX seed epoch.
pub const SEEDHASH_EPOCH_BLOCKS: u64 = 2048;
/// Delay before a new seed takes effect.
pub const SEEDHASH_EPOCH_LAG: u64 = 64;
/// Blocks in the timestamp median window.
pub const TIMESTAMP_CHECK_WINDOW: usize = 60;

/// The height of the block whose hash seeds RandomX at `height` (`rx_seedheight`).
pub fn seed_height(height: u64) -> u64 {
    if height <= SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG {
        0
    } else {
        (height - SEEDHASH_EPOCH_LAG - 1) & !(SEEDHASH_EPOCH_BLOCKS - 1)
    }
}

/// Checks a block's proof of work.
pub trait PowVerifier {
    /// Whether the RandomX hash of `pow_blob` under `seed_hash` meets `difficulty`.
    fn verify(&self, seed_hash: &Hash, pow_blob: &[u8], difficulty: u128) -> bool;
}

/// Where a transaction sits in the main chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Inclusion {
    /// The block's hash.
    pub block_hash: Hash,
    /// The block's height.
    pub height: u64,
    /// The block's timestamp.
    pub timestamp: u64,
    /// Blocks on the main chain from this block to the tip, inclusive.
    pub confirmations: u64,
}

/// A view of the Monero chain that can place a transaction in it.
pub trait ChainView {
    /// Check `proof` places `tx_hash` in a main-chain block and say where.
    fn verify_inclusion(&self, tx_hash: &Hash, proof: &InclusionProof) -> Result<Inclusion, Error>;
    /// Whether the block `hash` is known and on the main chain.
    fn is_on_main_chain(&self, hash: &Hash) -> bool;
}

/// A known header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct HeaderEntry {
    /// The block hash.
    pub hash: Hash,
    /// The parent's hash (zero for the first checkpoint block).
    pub prev: Hash,
    /// The height.
    pub height: u64,
    /// The timestamp.
    pub timestamp: u64,
    /// The cumulative difficulty up to and including this block.
    pub cumulative_difficulty: u128,
}

/// A trusted block from which the client starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct CheckpointEntry {
    /// The height.
    pub height: u64,
    /// The block hash.
    pub hash: Hash,
    /// The timestamp.
    pub timestamp: u64,
    /// The cumulative difficulty.
    pub cumulative_difficulty: u128,
}

/// The light client's state.
#[derive(Clone, Debug, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct HeaderChain {
    entries: BTreeMap<Hash, HeaderEntry>,
    /// Main-chain hashes; `main[i]` is at height `base + i`.
    main: Vec<Hash>,
    base: u64,
    /// Trusted RandomX seed hashes for seed heights below `base`.
    seeds: BTreeMap<u64, Hash>,
}

impl HeaderChain {
    /// Start from `checkpoint`: at least [`DIFFICULTY_BLOCKS_COUNT`]
    /// consecutive blocks, oldest first. `seeds` gives the hash of any RandomX
    /// seed block below the checkpoint that the next headers will need.
    pub fn from_checkpoint(checkpoint: &[CheckpointEntry], seeds: &[(u64, Hash)]) -> Result<Self, Error> {
        if checkpoint.len() < DIFFICULTY_BLOCKS_COUNT {
            return Err(Error::BadCheckpoint);
        }
        let base = checkpoint[0].height;
        let mut entries = BTreeMap::new();
        let mut main = Vec::with_capacity(checkpoint.len());
        let mut prev = [0u8; 32];
        for (i, c) in checkpoint.iter().enumerate() {
            if c.height != base + i as u64
                || (i > 0 && c.cumulative_difficulty <= checkpoint[i - 1].cumulative_difficulty)
            {
                return Err(Error::BadCheckpoint);
            }
            entries.insert(
                c.hash,
                HeaderEntry {
                    hash: c.hash,
                    prev,
                    height: c.height,
                    timestamp: c.timestamp,
                    cumulative_difficulty: c.cumulative_difficulty,
                },
            );
            main.push(c.hash);
            prev = c.hash;
        }
        Ok(HeaderChain { entries, main, base, seeds: seeds.iter().copied().collect() })
    }

    /// The tip of the main chain.
    pub fn tip(&self) -> &HeaderEntry {
        &self.entries[self.main.last().expect("checkpoint is not empty")]
    }

    /// A known header.
    pub fn get(&self, hash: &Hash) -> Option<&HeaderEntry> {
        self.entries.get(hash)
    }

    /// The main-chain block hash at `height`.
    pub fn main_hash(&self, height: u64) -> Option<&Hash> {
        self.main.get(usize::try_from(height.checked_sub(self.base)?).ok()?)
    }

    fn on_main(&self, entry: &HeaderEntry) -> bool {
        self.main_hash(entry.height) == Some(&entry.hash)
    }

    /// Up to `n` ancestors starting with `hash`, newest first.
    fn ancestors(&self, hash: &Hash, n: usize) -> Vec<&HeaderEntry> {
        let mut out = Vec::with_capacity(n);
        let mut cur = self.entries.get(hash);
        while let Some(e) = cur {
            out.push(e);
            if out.len() == n {
                break;
            }
            cur = self.entries.get(&e.prev);
        }
        out
    }

    /// The seed hash for a block at `height` whose parent is `parent`.
    fn seed_for(&self, height: u64, parent: &HeaderEntry) -> Result<Hash, Error> {
        let sh = seed_height(height);
        if sh < self.base {
            return self.seeds.get(&sh).copied().ok_or(Error::UnknownSeed);
        }
        let mut cur = parent;
        loop {
            if self.on_main(cur) {
                return self.main_hash(sh).copied().ok_or(Error::UnknownSeed);
            }
            if cur.height == sh {
                return Ok(cur.hash);
            }
            cur = self.entries.get(&cur.prev).ok_or(Error::UnknownSeed)?;
        }
    }

    /// Check and add a header, given the root of its transaction tree and its
    /// transaction count (both from the block). Returns the block hash.
    ///
    /// A header already known is accepted again without checks.
    pub fn submit_header(
        &mut self,
        header: &[u8],
        tx_root: &Hash,
        tx_count: u64,
        pow: &impl PowVerifier,
    ) -> Result<Hash, Error> {
        let hashed = hash_block(header, tx_root, tx_count)?;
        if self.entries.contains_key(&hashed.hash) {
            return Ok(hashed.hash);
        }
        if hashed.header.hardfork_version < RANDOMX_HARD_FORK {
            return Err(Error::UnsupportedHardFork);
        }
        let parent = *self.entries.get(&hashed.header.previous).ok_or(Error::UnknownParent)?;
        let height = parent.height + 1;

        let ancestors = self.ancestors(&parent.hash, DIFFICULTY_BLOCKS_COUNT);
        if ancestors.len() < DIFFICULTY_BLOCKS_COUNT {
            return Err(Error::InsufficientHistory);
        }
        let mut recent: Vec<u64> = ancestors[..TIMESTAMP_CHECK_WINDOW].iter().map(|e| e.timestamp).collect();
        recent.sort_unstable();
        let mid = recent.len() / 2;
        let median = if recent.len().is_multiple_of(2) {
            // epee's median of an even count: the mean of the two middle values, rounded down.
            ((u128::from(recent[mid - 1]) + u128::from(recent[mid])) / 2) as u64
        } else {
            recent[mid]
        };
        if hashed.header.timestamp < median {
            return Err(Error::TimestampTooEarly);
        }

        let timestamps: Vec<u64> = ancestors.iter().rev().map(|e| e.timestamp).collect();
        let cumulative: Vec<u128> = ancestors.iter().rev().map(|e| e.cumulative_difficulty).collect();
        let difficulty = next_difficulty(&timestamps, &cumulative).ok_or(Error::DifficultyOverflow)?;

        let seed = self.seed_for(height, &parent)?;
        if !pow.verify(&seed, &hashed.pow_blob, difficulty) {
            return Err(Error::BadProofOfWork);
        }

        let entry = HeaderEntry {
            hash: hashed.hash,
            prev: parent.hash,
            height,
            timestamp: hashed.header.timestamp,
            cumulative_difficulty: parent
                .cumulative_difficulty
                .checked_add(difficulty)
                .ok_or(Error::DifficultyOverflow)?,
        };
        self.entries.insert(entry.hash, entry);
        if entry.cumulative_difficulty > self.tip().cumulative_difficulty {
            self.reorganise_to(entry);
        }
        Ok(entry.hash)
    }

    /// Make `tip` the main chain's tip.
    fn reorganise_to(&mut self, tip: HeaderEntry) {
        let mut branch = Vec::new();
        let mut cur = tip;
        while !self.on_main(&cur) {
            branch.push(cur.hash);
            cur = self.entries[&cur.prev];
        }
        let keep = usize::try_from(cur.height - self.base).expect("height fits") + 1;
        self.main.truncate(keep);
        self.main.extend(branch.into_iter().rev());
    }
}

impl ChainView for HeaderChain {
    fn verify_inclusion(&self, tx_hash: &Hash, proof: &InclusionProof) -> Result<Inclusion, Error> {
        let block = proof.block(tx_hash)?;
        let entry = self.entries.get(&block.hash).ok_or(Error::UnknownBlock)?;
        if !self.on_main(entry) {
            return Err(Error::NotInMainChain);
        }
        Ok(Inclusion {
            block_hash: entry.hash,
            height: entry.height,
            timestamp: entry.timestamp,
            confirmations: self.tip().height - entry.height + 1,
        })
    }

    fn is_on_main_chain(&self, hash: &Hash) -> bool {
        self.entries.get(hash).is_some_and(|e| self.on_main(e))
    }
}
