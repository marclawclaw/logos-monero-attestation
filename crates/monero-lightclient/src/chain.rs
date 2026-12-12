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
//! Anyone may submit headers. The heaviest chain (by cumulative difficulty) is
//! the main chain; a heavier fork reorganises it, so competing headers settle
//! as soon as one branch outweighs the other. Transaction validity and the
//! miner transaction are not checked, so the client assumes an honest majority
//! of hash power. Monero's future-timestamp limit (two hours ahead of the
//! node's clock) is checked against the caller's clock by
//! [`HeaderChain::submit_header_at`]. Without a proof-of-work check,
//! "heaviest" means nothing: anyone can forge a heavier chain.
//!
//! A client follows one [`Network`], fixed when it starts, and has an
//! attestation id ([`ChainHead::attestation`]): what a bridge market names to
//! say which source of Monero chain state it trusts.
//!
//! The state is kept in [`Table`]s so that a program can load only the
//! records a header needs (see [`crate::store`]): the tip lives in the small
//! [`ChainHead`], each header is a small entry, the main chain is an index from
//! height to hash, and the difficulty history needed to check the next block is
//! one [`Window`] for the main chain plus a [`Branch`] per block off it. The
//! index and the main chain's entries are pruned [`KEEP_HEADERS`] below the
//! tip.
//!
//! A fork may start at most [`ChainHead::max_fork_depth`] blocks below the
//! main tip, a bound fixed when the client starts. Once a fork's starting
//! point falls deeper, its blocks can no longer be extended or become the main
//! chain, and anyone may delete them with [`HeaderChain::prune_fork`]. Without
//! a proof-of-work check this bounds what fake forks can cost only in time:
//! they stay until pruned. A pruned block leaves a small marker for good, so
//! that it still reads as orphaned ([`BlockStatus::Orphaned`]) rather than
//! unknown.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::{
    block::{hash_block, InclusionProof},
    difficulty::{next_difficulty, DIFFICULTY_BLOCKS_COUNT},
    keys::Network,
    store::{Misses, Partial, StoreError, StoredChange, Table},
    util::keccak256,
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
/// Main-chain blocks kept in the height index (with their entries), about 30
/// days: evidence about an older block is refused as unknown.
pub const KEEP_HEADERS: u64 = 21_600;
/// Monero's limit on how far ahead of a node's clock a block's timestamp may
/// be (`CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT`), in seconds.
pub const FUTURE_TIME_LIMIT: u64 = 7200;
/// The default for [`ChainHead::max_fork_depth`]. Monero's deepest
/// reorganisation so far was 18 blocks.
pub const DEFAULT_MAX_FORK_DEPTH: u64 = 50;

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

/// What a chain view knows of a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum BlockStatus {
    /// On the main chain.
    Main,
    /// Known, and off the main chain: a reorganisation left it behind.
    Orphaned,
    /// Never seen, or forgotten (pruned): nothing can be said about it.
    Unknown,
}

/// A view of the Monero chain that can place a transaction in it: a source of
/// chain state a bridge market trusts.
pub trait ChainView {
    /// Check `proof` places `tx_hash` in a main-chain block and say where.
    fn verify_inclusion(&self, tx_hash: &Hash, proof: &InclusionProof) -> Result<Inclusion, Error>;
    /// What is known of the block `hash`.
    fn block_status(&self, hash: &Hash) -> BlockStatus;
    /// Whether the block `hash` is known and on the main chain.
    fn is_on_main_chain(&self, hash: &Hash) -> bool {
        self.block_status(hash) == BlockStatus::Main
    }
    /// The source's identity: what a market records to name it.
    fn attestation(&self) -> Hash;
    /// The Monero network it follows.
    fn network(&self) -> Network;
    /// How far below the tip a fork may start and still become the main
    /// chain: a reorganisation deeper than this is never followed.
    fn max_fork_depth(&self) -> u64;
    /// Main-chain blocks below the tip whose transactions it can still place
    /// (older evidence is refused as unknown).
    fn retention(&self) -> u64 {
        KEEP_HEADERS
    }
    /// How it checks proofs of work. A bare light client checks them as its
    /// caller's verifier does, which it cannot vouch for: unchecked.
    fn pow(&self) -> crate::attestation::PowMode {
        crate::attestation::PowMode::Unchecked
    }
}

/// A known header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct HeaderEntry {
    /// The block hash.
    pub hash: Hash,
    /// The parent's hash.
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

/// The difficulty history up to a block: what its child needs to compute its
/// difficulty and check its timestamp.
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Window {
    /// Timestamps, oldest first.
    pub timestamps: Vec<u64>,
    /// Each block's own difficulty, oldest first. The oldest's is not needed
    /// and may be 0.
    pub difficulties: Vec<u64>,
    /// The newest block's cumulative difficulty.
    pub cumulative: u128,
}

impl Window {
    fn from_checkpoint(checkpoint: &[CheckpointEntry]) -> Result<Self, Error> {
        let mut w = Window::default();
        let mut prev: Option<u128> = None;
        for c in checkpoint {
            let d = match prev {
                Some(p) => u64::try_from(c.cumulative_difficulty - p).map_err(|_| Error::DifficultyOverflow)?,
                None => 0,
            };
            w.timestamps.push(c.timestamp);
            w.difficulties.push(d);
            prev = Some(c.cumulative_difficulty);
        }
        w.cumulative = prev.ok_or(Error::BadCheckpoint)?;
        Ok(w)
    }

    /// Blocks in the window.
    pub fn len(&self) -> usize {
        self.timestamps.len()
    }

    /// Whether the window is empty.
    pub fn is_empty(&self) -> bool {
        self.timestamps.is_empty()
    }

    /// Cumulative difficulties, oldest first.
    pub fn cumulative_difficulties(&self) -> Vec<u128> {
        let mut out = alloc::vec![0u128; self.len()];
        let mut c = self.cumulative;
        for i in (0..self.len()).rev() {
            out[i] = c;
            c = c.saturating_sub(u128::from(self.difficulties[i]));
        }
        out
    }

    /// The last `len` blocks of the window once its `newest` newest are dropped.
    fn ending(&self, newest: usize, len: usize) -> Option<Window> {
        let end = self.len().checked_sub(newest)?;
        let start = end.checked_sub(len)?;
        let dropped: u128 = self.difficulties[end..].iter().map(|&d| u128::from(d)).sum();
        Some(Window {
            timestamps: self.timestamps[start..end].to_vec(),
            difficulties: self.difficulties[start..end].to_vec(),
            cumulative: self.cumulative - dropped,
        })
    }

    /// The difficulty of a child of the window's newest block stamped
    /// `timestamp`, once its timestamp is checked against the median of the
    /// last [`TIMESTAMP_CHECK_WINDOW`] blocks. The window must hold
    /// [`DIFFICULTY_BLOCKS_COUNT`] blocks.
    pub fn next_difficulty_for(&self, timestamp: u64) -> Result<u128, Error> {
        if self.len() < DIFFICULTY_BLOCKS_COUNT {
            return Err(Error::InsufficientHistory);
        }
        let mut recent: Vec<u64> = self.timestamps[self.len() - TIMESTAMP_CHECK_WINDOW..].to_vec();
        recent.sort_unstable();
        let mid = recent.len() / 2;
        let median = if recent.len().is_multiple_of(2) {
            // epee's median of an even count: the mean of the two middle values, rounded down.
            ((u128::from(recent[mid - 1]) + u128::from(recent[mid])) / 2) as u64
        } else {
            recent[mid]
        };
        if timestamp < median {
            return Err(Error::TimestampTooEarly);
        }
        next_difficulty(&self.timestamps, &self.cumulative_difficulties()).ok_or(Error::DifficultyOverflow)
    }

    /// Append a block, keeping at most `max` blocks.
    pub(crate) fn push(&mut self, timestamp: u64, difficulty: u128, max: usize) -> Result<(), Error> {
        self.timestamps.push(timestamp);
        self.difficulties.push(u64::try_from(difficulty).map_err(|_| Error::DifficultyOverflow)?);
        self.cumulative = self.cumulative.checked_add(difficulty).ok_or(Error::DifficultyOverflow)?;
        let excess = self.len().saturating_sub(max);
        self.timestamps.drain(..excess);
        self.difficulties.drain(..excess);
        Ok(())
    }
}

/// A block off the main chain: the difficulty history its child needs, and
/// the main-chain height its branch starts from.
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Branch {
    /// The height of the main-chain block the branch grew from, when it was
    /// recorded. A later reorganisation can move the true fork point lower,
    /// never higher, so this errs towards keeping a branch.
    pub fork_height: u64,
    /// The difficulty history up to this block; empty if it was not known
    /// (the branch cannot then grow).
    pub window: Window,
}

/// The light client's small part, always at hand: its tip, how far down its
/// height index reaches, and its fork bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct ChainHead {
    /// The main chain's tip.
    pub tip: HeaderEntry,
    /// The lowest height in the height index. Seed blocks below it are in
    /// the seed table.
    pub base: u64,
    /// How far below the main tip a fork may start, fixed when the client
    /// starts. The main chain keeps [`DIFFICULTY_BLOCKS_COUNT`] plus this many
    /// blocks of difficulty history, so a fork from up to this depth can be
    /// checked; a fork from deeper is refused, and its blocks may be pruned.
    pub max_fork_depth: u64,
    /// The Monero network followed, fixed when the client starts.
    pub network: Network,
    /// The client's attestation id ([`ChainView::attestation`]), fixed when it
    /// starts: by default a hash of its network, fork bound and checkpoint
    /// ([`HeaderChain::default_attestation`]).
    pub attestation: Hash,
}

/// Table tags of the light client's records (see [`crate::store`]).
pub mod tags {
    /// Header entries, by hash.
    pub const ENTRY: u8 = 0x01;
    /// Main-chain hashes, by height.
    pub const MAIN: u8 = 0x02;
    /// [`super::Branch`] records of blocks off the main chain, by hash.
    pub const WINDOW: u8 = 0x03;
    /// RandomX seed hashes below the height index, by height.
    pub const SEED: u8 = 0x04;
    /// The main chain's difficulty window: one record, key `()`.
    pub const MAIN_WINDOW: u8 = 0x05;
    /// Markers of pruned fork blocks (their height), by hash.
    pub const ORPHAN: u8 = 0x06;
}

/// The light client's state (see the module documentation).
#[derive(Clone, Debug, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct HeaderChain {
    head: ChainHead,
    entries: Table<Hash, HeaderEntry>,
    main: Table<u64, Hash>,
    windows: Table<Hash, Branch>,
    seeds: Table<u64, Hash>,
    main_window: Table<(), Window>,
    orphans: Table<Hash, u64>,
}

impl HeaderChain {
    /// Start from `checkpoint`: at least [`DIFFICULTY_BLOCKS_COUNT`]
    /// consecutive blocks, oldest first, the last of which becomes the tip.
    /// `seeds` gives the hash of any RandomX seed block below the checkpoint
    /// that the next headers will need; those in the checkpoint are taken from
    /// it. Forks may start up to [`DEFAULT_MAX_FORK_DEPTH`] blocks deep.
    pub fn from_checkpoint(checkpoint: &[CheckpointEntry], seeds: &[(u64, Hash)]) -> Result<Self, Error> {
        Self::from_checkpoint_with(checkpoint, seeds, DEFAULT_MAX_FORK_DEPTH)
    }

    /// [`HeaderChain::from_checkpoint`] with forks allowed to start up to
    /// `max_fork_depth` blocks below the tip (less than [`KEEP_HEADERS`]).
    /// The bound cannot change afterwards.
    pub fn from_checkpoint_with(
        checkpoint: &[CheckpointEntry],
        seeds: &[(u64, Hash)],
        max_fork_depth: u64,
    ) -> Result<Self, Error> {
        Self::from_checkpoint_on(Network::Mainnet, checkpoint, seeds, max_fork_depth)
    }

    /// [`HeaderChain::from_checkpoint_with`] following `network`. The
    /// attestation id is [`HeaderChain::default_attestation`]; replace it with
    /// [`HeaderChain::with_attestation`].
    pub fn from_checkpoint_on(
        network: Network,
        checkpoint: &[CheckpointEntry],
        seeds: &[(u64, Hash)],
        max_fork_depth: u64,
    ) -> Result<Self, Error> {
        if checkpoint.len() < DIFFICULTY_BLOCKS_COUNT || max_fork_depth >= KEEP_HEADERS {
            return Err(Error::BadCheckpoint);
        }
        let first = checkpoint[0].height;
        for (i, c) in checkpoint.iter().enumerate() {
            if c.height != first + i as u64
                || (i > 0 && c.cumulative_difficulty <= checkpoint[i - 1].cumulative_difficulty)
            {
                return Err(Error::BadCheckpoint);
            }
        }
        let last = checkpoint[checkpoint.len() - 1];
        let tip = HeaderEntry {
            hash: last.hash,
            prev: checkpoint[checkpoint.len() - 2].hash,
            height: last.height,
            timestamp: last.timestamp,
            cumulative_difficulty: last.cumulative_difficulty,
        };
        let attestation = Self::default_attestation(network, max_fork_depth, &checkpoint[0].hash, &tip.hash);
        let mut chain = HeaderChain {
            head: ChainHead { tip, base: tip.height, max_fork_depth, network, attestation },
            entries: Table::new(),
            main: Table::new(),
            windows: Table::new(),
            seeds: Table::new(),
            main_window: Table::new(),
            orphans: Table::new(),
        };
        chain.entries.insert(tip.hash, tip);
        chain.main.insert(tip.height, tip.hash);
        let start = checkpoint.len().saturating_sub(chain.main_window_len());
        chain.main_window.insert((), Window::from_checkpoint(&checkpoint[start..])?);
        for &(h, hash) in seeds {
            chain.seeds.insert(h, hash);
        }
        for c in &checkpoint[..checkpoint.len() - 1] {
            if c.height % SEEDHASH_EPOCH_BLOCKS == 0 {
                chain.seeds.insert(c.height, c.hash);
            }
        }
        chain.settle();
        Ok(chain)
    }

    /// The attestation id a client gets by default: a hash of its network,
    /// fork bound and checkpoint (first and last block).
    pub fn default_attestation(network: Network, max_fork_depth: u64, first: &Hash, last: &Hash) -> Hash {
        let mut data = Vec::with_capacity(48 + 64);
        data.extend_from_slice(b"zXMR attestation: header chain v1");
        data.push(network as u8);
        data.extend_from_slice(&max_fork_depth.to_le_bytes());
        data.extend_from_slice(first);
        data.extend_from_slice(last);
        keccak256(&data)
    }

    /// The same client under attestation id `attestation`: for instance the
    /// account of the program that runs it.
    pub fn with_attestation(mut self, attestation: Hash) -> Self {
        self.head.attestation = attestation;
        self
    }

    /// A chain holding only `head`, its records to be loaded (see
    /// [`crate::store`]).
    pub fn partial(head: ChainHead) -> Self {
        HeaderChain {
            head,
            entries: Table::partial(),
            main: Table::partial(),
            windows: Table::partial(),
            seeds: Table::partial(),
            main_window: Table::partial(),
            orphans: Table::partial(),
        }
    }

    /// The tip and the height index's reach.
    pub fn head(&self) -> ChainHead {
        self.head
    }

    /// Records the chain starts with, besides its head: written once when a
    /// program starts from a checkpoint.
    pub fn records(&self) -> Vec<StoredChange> {
        let mut out = Vec::new();
        self.entries.stored_records(tags::ENTRY, &mut out);
        self.main.stored_records(tags::MAIN, &mut out);
        self.windows.stored_records(tags::WINDOW, &mut out);
        self.seeds.stored_records(tags::SEED, &mut out);
        self.main_window.stored_records(tags::MAIN_WINDOW, &mut out);
        self.orphans.stored_records(tags::ORPHAN, &mut out);
        out
    }

    /// Forget the changes so far (see [`Table::settle`]).
    pub fn settle(&mut self) {
        self.entries.settle();
        self.main.settle();
        self.windows.settle();
        self.seeds.settle();
        self.main_window.settle();
        self.orphans.settle();
    }

    /// The tip of the main chain.
    pub fn tip(&self) -> &HeaderEntry {
        &self.head.tip
    }

    /// A known header.
    pub fn get(&self, hash: &Hash) -> Option<&HeaderEntry> {
        if *hash == self.head.tip.hash {
            return Some(&self.head.tip);
        }
        self.entries.get(hash)
    }

    /// The main-chain block hash at `height`, if still indexed.
    pub fn main_hash(&self, height: u64) -> Option<&Hash> {
        if height == self.head.tip.height {
            return Some(&self.head.tip.hash);
        }
        if height < self.head.base || height > self.head.tip.height {
            return None;
        }
        self.main.get(&height)
    }

    fn on_main(&self, entry: &HeaderEntry) -> bool {
        self.main_hash(entry.height) == Some(&entry.hash)
    }

    /// Blocks of difficulty history the main chain keeps.
    fn main_window_len(&self) -> usize {
        DIFFICULTY_BLOCKS_COUNT + self.head.max_fork_depth as usize
    }

    /// The height a branch through `parent` starts from: `parent`'s own if
    /// it is on the main chain.
    fn fork_height_of(&self, parent: &HeaderEntry) -> Result<u64, Error> {
        if self.on_main(parent) {
            return Ok(parent.height);
        }
        self.windows.get(&parent.hash).map(|b| b.fork_height).ok_or(Error::InsufficientHistory)
    }

    /// Whether a branch from `fork_height` starts too deep to be kept.
    fn too_deep(&self, fork_height: u64) -> bool {
        self.head.tip.height.saturating_sub(fork_height) > self.head.max_fork_depth
    }

    /// The difficulty window ending at `parent`.
    pub(crate) fn window_for(&self, parent: &HeaderEntry) -> Result<Window, Error> {
        if self.on_main(parent) {
            let depth =
                usize::try_from(self.head.tip.height - parent.height).map_err(|_| Error::InsufficientHistory)?;
            let main = self.main_window.get(&()).ok_or(Error::InsufficientHistory)?;
            return main.ending(depth, DIFFICULTY_BLOCKS_COUNT).ok_or(Error::InsufficientHistory);
        }
        self.windows.get(&parent.hash).map(|b| b.window.clone()).ok_or(Error::InsufficientHistory)
    }

    /// The difficulty window a child of the known block `parent` is checked
    /// against. Refuses a parent whose branch starts deeper than the fork
    /// bound, as [`HeaderChain::submit_header`] does.
    pub(crate) fn child_window(&self, parent: &HeaderEntry) -> Result<Window, Error> {
        if self.too_deep(self.fork_height_of(parent)?) {
            return Err(Error::ForkTooDeep);
        }
        self.window_for(parent)
    }

    /// The seed hash for a block at `height` whose parent is `parent`.
    pub(crate) fn seed_for(&self, height: u64, parent: &HeaderEntry) -> Result<Hash, Error> {
        let sh = seed_height(height);
        if sh < self.head.base {
            return self.seeds.get(&sh).copied().ok_or(Error::UnknownSeed);
        }
        let mut cur = *parent;
        loop {
            if self.on_main(&cur) {
                return self.main_hash(sh).copied().ok_or(Error::UnknownSeed);
            }
            if cur.height == sh {
                return Ok(cur.hash);
            }
            cur = *self.get(&cur.prev).ok_or(Error::UnknownSeed)?;
        }
    }

    /// [`HeaderChain::submit_header`], refusing a header timestamped more than
    /// [`FUTURE_TIME_LIMIT`] after `now` (Unix seconds), as a Monero node
    /// refuses one ahead of its clock. A program must use this: a far-future
    /// tip would make a stalled client look up to date.
    pub fn submit_header_at(
        &mut self,
        header: &[u8],
        tx_root: &Hash,
        tx_count: u64,
        pow: &impl PowVerifier,
        now: u64,
    ) -> Result<Hash, Error> {
        let hashed = hash_block(header, tx_root, tx_count)?;
        if self.get(&hashed.hash).is_none() && hashed.header.timestamp > now.saturating_add(FUTURE_TIME_LIMIT) {
            return Err(Error::TimestampTooLate);
        }
        self.submit_header(header, tx_root, tx_count, pow)
    }

    /// Check and add a header, given the root of its transaction tree and its
    /// transaction count (both from the block). Returns the block hash. The
    /// future-timestamp limit is not checked: see
    /// [`HeaderChain::submit_header_at`].
    ///
    /// Anyone may submit a header; one already known is accepted again
    /// without checks.
    pub fn submit_header(
        &mut self,
        header: &[u8],
        tx_root: &Hash,
        tx_count: u64,
        pow: &impl PowVerifier,
    ) -> Result<Hash, Error> {
        let hashed = hash_block(header, tx_root, tx_count)?;
        if self.get(&hashed.hash).is_some() {
            return Ok(hashed.hash);
        }
        if hashed.header.hardfork_version < RANDOMX_HARD_FORK {
            return Err(Error::UnsupportedHardFork);
        }
        let parent = *self.get(&hashed.header.previous).ok_or(Error::UnknownParent)?;
        let height = parent.height + 1;
        let fork_height = self.fork_height_of(&parent)?;
        if self.too_deep(fork_height) {
            return Err(Error::ForkTooDeep);
        }

        let window = self.window_for(&parent)?;
        let difficulty = window.next_difficulty_for(hashed.header.timestamp)?;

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
        self.insert_entry(entry, &parent, fork_height, difficulty, |_| {
            let mut child = window;
            child.push(entry.timestamp, difficulty, DIFFICULTY_BLOCKS_COUNT)?;
            Ok(child)
        })?;
        Ok(entry.hash)
    }

    /// Add a header checked earlier, when the attestation took a claim of it
    /// ([`crate::fraud`]): its `entry` and `difficulty` as computed then from
    /// its parent. A block off the main chain takes the difficulty window up
    /// to it from its parent's, which is in the chain. Every check
    /// [`HeaderChain::submit_header`] makes is a function of the header and
    /// its ancestors, which the block hash fixes, except two that depend on
    /// the chain as it is now and are made again: the parent must be in the
    /// chain (not pruned) and its branch within the fork bound. A block
    /// already in the chain is accepted again.
    pub(crate) fn insert_settled(&mut self, entry: HeaderEntry, difficulty: u128) -> Result<(), Error> {
        if self.get(&entry.hash).is_some() {
            return Ok(());
        }
        let parent = *self.get(&entry.prev).ok_or(Error::UnknownParent)?;
        if parent.height + 1 != entry.height
            || parent.cumulative_difficulty.checked_add(difficulty) != Some(entry.cumulative_difficulty)
        {
            return Err(Error::UnknownParent);
        }
        let fork_height = self.fork_height_of(&parent)?;
        if self.too_deep(fork_height) {
            return Err(Error::ForkTooDeep);
        }
        let child_window = |chain: &Self| {
            let mut w = chain.window_for(&parent)?;
            w.push(entry.timestamp, difficulty, DIFFICULTY_BLOCKS_COUNT)?;
            Ok(w)
        };
        self.insert_entry(entry, &parent, fork_height, difficulty, child_window)
    }

    /// Add the checked `entry`, a child of `parent` on a branch from
    /// `fork_height`, moving the tip if it is the heaviest; `child_window`
    /// gives the difficulty window up to it, kept if it is off the main chain.
    fn insert_entry(
        &mut self,
        entry: HeaderEntry,
        parent: &HeaderEntry,
        fork_height: u64,
        difficulty: u128,
        child_window: impl FnOnce(&Self) -> Result<Window, Error>,
    ) -> Result<(), Error> {
        self.entries.insert(entry.hash, entry);
        if parent.hash == self.head.tip.hash {
            // The common case: the main chain grows.
            let mut main = self.main_window.get(&()).cloned().ok_or(Error::InsufficientHistory)?;
            main.push(entry.timestamp, difficulty, self.main_window_len())?;
            self.main_window.insert((), main);
            self.main.insert(entry.height, entry.hash);
            self.set_tip(entry);
        } else if entry.cumulative_difficulty > self.head.tip.cumulative_difficulty {
            self.reorganise_to(entry)?;
        } else {
            let window = child_window(self)?;
            self.windows.insert(entry.hash, Branch { fork_height, window });
        }
        Ok(())
    }

    /// Make `tip`, off the main chain, its tip. The blocks it displaces get
    /// windows of their own, so their branch can still grow back.
    fn reorganise_to(&mut self, tip: HeaderEntry) -> Result<(), Error> {
        let mut branch = Vec::new();
        let mut cur = tip;
        while !self.on_main(&cur) {
            branch.push(cur);
            cur = *self.get(&cur.prev).ok_or(Error::UnknownParent)?;
        }
        let fork = cur;
        let old_tip = self.head.tip;
        let depth = usize::try_from(old_tip.height - fork.height).map_err(|_| Error::InsufficientHistory)?;
        let old = self.main_window.get(&()).cloned().ok_or(Error::InsufficientHistory)?;
        // Windows for the displaced blocks, from the main window.
        for (k, height) in (fork.height + 1..=old_tip.height).enumerate() {
            let hash = *self.main_hash(height).ok_or(Error::UnknownParent)?;
            let window = old.ending(depth - k - 1, DIFFICULTY_BLOCKS_COUNT).unwrap_or_default();
            self.windows.insert(hash, Branch { fork_height: fork.height, window });
        }
        // The new main window: the old one up to the fork, then the branch.
        let mut main = old.ending(depth, old.len() - depth).ok_or(Error::InsufficientHistory)?;
        let mut parent_cumulative = fork.cumulative_difficulty;
        for e in branch.iter().rev() {
            main.push(e.timestamp, e.cumulative_difficulty - parent_cumulative, self.main_window_len())?;
            parent_cumulative = e.cumulative_difficulty;
            self.main.insert(e.height, e.hash);
            if e.hash != tip.hash {
                self.windows.remove(&e.hash);
            }
        }
        self.main_window.insert((), main);
        for height in tip.height + 1..=old_tip.height {
            self.main.remove(&height);
        }
        self.set_tip(tip);
        Ok(())
    }

    /// Delete the blocks `hashes` of forks that start more than
    /// [`ChainHead::max_fork_depth`] blocks below the main tip: their entries
    /// and branch records. Anyone may call it. A hash already gone is
    /// skipped; any other that is on the main chain, or on a branch still
    /// within the bound, refuses the whole call. Returns how many blocks
    /// were deleted.
    ///
    /// Nothing else needs these blocks: evidence must be in the main chain.
    /// Each leaves a marker for good (its hash and height, about 40 bytes) so
    /// that it still reads as [`BlockStatus::Orphaned`]: a bridge may need to
    /// know, at any later time, that a justified spend's block was orphaned.
    pub fn prune_fork(&mut self, hashes: &[Hash]) -> Result<u64, Error> {
        let mut pruned = 0;
        for hash in hashes {
            let entry = self.get(hash).copied();
            let branch = self.windows.get(hash).map(|b| b.fork_height);
            match (entry, branch) {
                (None, None) => continue,
                (Some(e), _) if self.on_main(&e) => return Err(Error::NotPrunable),
                (_, Some(fork_height)) if self.too_deep(fork_height) => {}
                _ => return Err(Error::NotPrunable),
            }
            self.entries.remove(hash);
            self.windows.remove(hash);
            if let Some(e) = entry {
                self.orphans.insert(*hash, e.height);
            }
            pruned += 1;
        }
        Ok(pruned)
    }

    /// Move the tip to `tip`, pruning the height index below the kept range.
    fn set_tip(&mut self, tip: HeaderEntry) {
        self.head.tip = tip;
        let keep_from = tip.height.saturating_sub(KEEP_HEADERS - 1);
        for height in self.head.base..keep_from {
            if let Some(hash) = self.main.remove(&height) {
                if height % SEEDHASH_EPOCH_BLOCKS == 0 {
                    self.seeds.insert(height, hash);
                }
                self.entries.remove(&hash);
            }
        }
        self.head.base = self.head.base.max(keep_from);
    }
}

impl Partial for HeaderChain {
    fn load(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<(), StoreError> {
        let (tag, k) = key.split_first().ok_or(StoreError::Malformed)?;
        match *tag {
            tags::ENTRY => self.entries.load_stored(k, value),
            tags::MAIN => self.main.load_stored(k, value),
            tags::WINDOW => self.windows.load_stored(k, value),
            tags::SEED => self.seeds.load_stored(k, value),
            tags::MAIN_WINDOW => self.main_window.load_stored(k, value),
            tags::ORPHAN => self.orphans.load_stored(k, value),
            _ => Err(StoreError::UnknownTag),
        }
    }

    fn misses(&self, out: &mut Misses) {
        self.entries.stored_misses(tags::ENTRY, out);
        self.main.stored_misses(tags::MAIN, out);
        self.windows.stored_misses(tags::WINDOW, out);
        self.seeds.stored_misses(tags::SEED, out);
        self.main_window.stored_misses(tags::MAIN_WINDOW, out);
        self.orphans.stored_misses(tags::ORPHAN, out);
    }

    fn make_strict(&mut self) {
        self.entries.make_strict(tags::ENTRY);
        self.main.make_strict(tags::MAIN);
        self.windows.make_strict(tags::WINDOW);
        self.seeds.make_strict(tags::SEED);
        self.main_window.make_strict(tags::MAIN_WINDOW);
        self.orphans.make_strict(tags::ORPHAN);
    }

    fn changes(&self, out: &mut Vec<StoredChange>) {
        self.entries.stored_changes(tags::ENTRY, out);
        self.main.stored_changes(tags::MAIN, out);
        self.windows.stored_changes(tags::WINDOW, out);
        self.seeds.stored_changes(tags::SEED, out);
        self.main_window.stored_changes(tags::MAIN_WINDOW, out);
        self.orphans.stored_changes(tags::ORPHAN, out);
    }
}

impl ChainView for HeaderChain {
    fn verify_inclusion(&self, tx_hash: &Hash, proof: &InclusionProof) -> Result<Inclusion, Error> {
        let block = proof.block(tx_hash)?;
        let entry = *self.get(&block.hash).ok_or(Error::UnknownBlock)?;
        if !self.on_main(&entry) {
            return Err(Error::NotInMainChain);
        }
        Ok(Inclusion {
            block_hash: entry.hash,
            height: entry.height,
            timestamp: entry.timestamp,
            confirmations: self.tip().height - entry.height + 1,
        })
    }

    fn block_status(&self, hash: &Hash) -> BlockStatus {
        match self.get(hash) {
            Some(e) if self.on_main(e) => BlockStatus::Main,
            Some(_) => BlockStatus::Orphaned,
            None if self.orphans.contains_key(hash) => BlockStatus::Orphaned,
            None => BlockStatus::Unknown,
        }
    }

    fn attestation(&self) -> Hash {
        self.head.attestation
    }

    fn network(&self) -> Network {
        self.head.network
    }

    fn max_fork_depth(&self) -> u64 {
        self.head.max_fork_depth
    }
}
