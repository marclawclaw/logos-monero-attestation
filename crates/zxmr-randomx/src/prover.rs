//! The prover's side: a run of the step machine on full memory with its
//! Merkle trees, which gives the root at any step and the witness of any
//! step. This is what a claimant posts roots and witnesses from, and what a
//! watcher compares claimed roots against.
//!
//! A [`Run`] keeps a cursor: a state, its memory and the trees over the
//! memory. Trees are rehashed lazily, only where lines changed and only when
//! a root or a witness is wanted, so running forward costs little more than
//! [`crate::run`]. Answering a bisection query for an earlier step restores
//! the nearest **checkpoint** at or before it and runs forward from there:
//!
//! * the hash part takes a checkpoint every [`HASH_INTERVAL`] steps as it
//!   first passes them (state and scratchpad, about 2 MiB each: 65 for a
//!   whole hash), so a query replays at most that many steps (a few
//!   milliseconds);
//! * the cache part's memory is 256 MiB, so it takes none by itself: a
//!   bisecting party calls [`Run::checkpoint`] at the start of the range it
//!   agrees on, which is where later queries go back to. Restoring rehashes
//!   the whole cache tree once (8M compressions).

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec, vec::Vec};

use crate::{
    commit::{cache_end, hash_end, programs_next, programs_start, state_root, Root},
    machine::{step, Phase, State, StepKind},
    memory::{Line, Memory, Region, CACHE_LINES, LINE_SIZE, SCRATCHPAD_LINES},
    merkle::{leaf, Hash, MerkleTree, CACHE_DEPTH, SCRATCHPAD_DEPTH},
    superscalar::Program,
    witness::{Opening, StepWitness, Witness},
    Cache,
};

/// Steps between the hash part's automatic checkpoints.
pub const HASH_INTERVAL: u64 = 1 << 16;

/// A finished cache with its Merkle tree: what every hash part of its seed
/// epoch reads.
pub struct SealedCache {
    /// The cache's lines.
    pub memory: Vec<u8>,
    /// Their tree (clean).
    pub tree: MerkleTree,
    /// The superscalar programs.
    pub programs: Vec<Program>,
    /// The programs hash ([`crate::commit::programs_hash`]).
    pub programs_hash: Hash,
}

impl SealedCache {
    /// Seal a cache built by [`crate::cache`]: hash its tree.
    pub fn new(cache: Cache) -> Self {
        let mut tree = MerkleTree::stale(CACHE_DEPTH);
        tree.flush(&cache.memory);
        let programs_hash = crate::commit::programs_hash(&cache.programs);
        Self { memory: cache.memory, tree, programs: cache.programs, programs_hash }
    }

    /// The cache's Merkle root.
    pub fn root(&self) -> Hash {
        self.tree.root()
    }
}

enum CacheMem {
    /// The cache part's, being written.
    Owned(Vec<u8>, MerkleTree),
    /// The hash part's, read-only.
    Shared(Arc<SealedCache>),
}

/// Full memory with trees that follow its writes.
struct Tracked {
    cache: CacheMem,
    scratchpad: Vec<u8>,
    sp_tree: MerkleTree,
}

fn line_at(bytes: &[u8], index: u32) -> Line {
    let at = index as usize * LINE_SIZE;
    bytes[at..at + LINE_SIZE].try_into().expect("64")
}

impl Tracked {
    fn line(&self, region: Region, index: u32) -> Line {
        match (region, &self.cache) {
            (Region::Cache, CacheMem::Owned(b, _)) => line_at(b, index),
            (Region::Cache, CacheMem::Shared(c)) => line_at(&c.memory, index),
            (Region::Scratchpad, _) => line_at(&self.scratchpad, index),
        }
    }

    fn flush(&mut self) {
        if let CacheMem::Owned(b, t) = &mut self.cache {
            t.flush(b);
        }
        self.sp_tree.flush(&self.scratchpad);
    }

    fn tree(&self, region: Region) -> &MerkleTree {
        match (region, &self.cache) {
            (Region::Cache, CacheMem::Owned(_, t)) => t,
            (Region::Cache, CacheMem::Shared(c)) => &c.tree,
            (Region::Scratchpad, _) => &self.sp_tree,
        }
    }
}

impl Memory for Tracked {
    fn read(&mut self, region: Region, index: u32) -> Line {
        self.line(region, index)
    }

    fn write(&mut self, region: Region, index: u32, line: &Line) {
        let (bytes, tree) = match (region, &mut self.cache) {
            (Region::Cache, CacheMem::Owned(b, t)) => (b, t),
            (Region::Cache, CacheMem::Shared(_)) => panic!("the hash part never writes the cache"),
            (Region::Scratchpad, _) => (&mut self.scratchpad, &mut self.sp_tree),
        };
        let at = index as usize * LINE_SIZE;
        bytes[at..at + LINE_SIZE].copy_from_slice(line);
        tree.mark(index);
    }
}

/// Records a step's openings over unchanged memory, keeping its writes
/// aside until the multiproof is taken from the trees as they were.
struct Recording<'a> {
    inner: &'a Tracked,
    lines: BTreeMap<(u8, u32), (Line, bool)>,
    openings: Vec<Opening>,
}

fn slot(region: Region) -> u8 {
    match region {
        Region::Cache => 0,
        Region::Scratchpad => 1,
    }
}

const REGIONS: [Region; 2] = [Region::Cache, Region::Scratchpad];

impl Memory for Recording<'_> {
    fn read(&mut self, region: Region, index: u32) -> Line {
        let inner = self.inner;
        let openings = &mut self.openings;
        self.lines
            .entry((slot(region), index))
            .or_insert_with(|| {
                let line = inner.line(region, index);
                openings.push(Opening::Line(line));
                (line, false)
            })
            .0
    }

    fn write(&mut self, region: Region, index: u32, line: &Line) {
        let inner = self.inner;
        let openings = &mut self.openings;
        let e = self.lines.entry((slot(region), index)).or_insert_with(|| {
            openings.push(Opening::Leaf(leaf(&inner.line(region, index))));
            ([0; 64], false)
        });
        *e = (*line, true);
    }
}

/// Where a run starts.
enum Start {
    Cache(Vec<u8>),
    Hash(Arc<SealedCache>, Vec<u8>),
}

/// A saved position: everything but the trees, which are rehashed on
/// restore.
struct Snapshot {
    state: State,
    programs: Hash,
    cache: Option<Vec<u8>>,
    scratchpad: Vec<u8>,
}

/// A run of the cache part or of the hash part, with roots and witnesses
/// at any step.
pub struct Run {
    start: Start,
    step: u64,
    state: State,
    /// The programs hash: a chain over those generated so far in the cache
    /// part, the cache's in the hash part.
    programs: Hash,
    mem: Tracked,
    checkpoints: BTreeMap<u64, Snapshot>,
    interval: u64,
}

impl Run {
    /// The cache part for `key`, at step 0; `None` if the key is too long.
    /// Takes 514 MiB (the cache and its tree).
    pub fn cache(key: &[u8]) -> Option<Self> {
        let state = State::cache(key)?;
        Some(Self {
            start: Start::Cache(key.to_vec()),
            step: 0,
            state,
            programs: programs_start(),
            mem: Tracked {
                cache: CacheMem::Owned(vec![0; CACHE_LINES as usize * LINE_SIZE], MerkleTree::empty(CACHE_DEPTH)),
                scratchpad: vec![0; SCRATCHPAD_LINES as usize * LINE_SIZE],
                sp_tree: MerkleTree::empty(SCRATCHPAD_DEPTH),
            },
            checkpoints: BTreeMap::new(),
            interval: 0,
        })
    }

    /// The hash part of `input` from `cache`, at step 0.
    pub fn hash(cache: Arc<SealedCache>, input: &[u8]) -> Self {
        let state = State::hash(cache.programs.clone(), input);
        let programs = cache.programs_hash;
        Self {
            start: Start::Hash(cache.clone(), input.to_vec()),
            step: 0,
            state,
            programs,
            mem: Tracked {
                cache: CacheMem::Shared(cache),
                scratchpad: vec![0; SCRATCHPAD_LINES as usize * LINE_SIZE],
                sp_tree: MerkleTree::empty(SCRATCHPAD_DEPTH),
            },
            checkpoints: BTreeMap::new(),
            interval: HASH_INTERVAL,
        }
    }

    /// Take a checkpoint every `interval` steps (0: none) as the run first
    /// passes them.
    pub fn set_interval(&mut self, interval: u64) {
        self.interval = interval;
    }

    /// The cursor's step.
    pub fn step_index(&self) -> u64 {
        self.step
    }

    /// The cursor's state (with its superscalar programs).
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Steps with checkpoints.
    pub fn checkpoints(&self) -> impl Iterator<Item = u64> + '_ {
        self.checkpoints.keys().copied()
    }

    /// Save the cursor's position, to come back to it.
    pub fn checkpoint(&mut self) {
        let snap = Snapshot {
            state: self.state.clone(),
            programs: self.programs,
            cache: match &self.mem.cache {
                CacheMem::Owned(b, _) => Some(b.clone()),
                CacheMem::Shared(_) => None,
            },
            scratchpad: self.mem.scratchpad.clone(),
        };
        self.checkpoints.insert(self.step, snap);
    }

    /// Drop the checkpoints of steps outside `range`.
    pub fn retain_checkpoints(&mut self, range: core::ops::RangeInclusive<u64>) {
        self.checkpoints.retain(|s, _| range.contains(s));
    }

    fn auto_checkpoint(&mut self) {
        if self.interval != 0 && self.step.is_multiple_of(self.interval) && !self.checkpoints.contains_key(&self.step) {
            self.checkpoint();
        }
    }

    /// Bookkeeping after a step from a state of `kind`.
    fn stepped(&mut self, kind: StepKind) {
        if kind == StepKind::Superscalar {
            self.programs = programs_next(&self.programs, self.state.superscalar.last().expect("a program"));
        }
        self.step += 1;
    }

    /// One step.
    pub fn advance(&mut self) {
        self.auto_checkpoint();
        let kind = self.state.kind();
        step(&mut self.state, &mut self.mem);
        self.stepped(kind);
    }

    /// Step until halted; returns the step it halted at (the run's length
    /// from step 0).
    pub fn run_to_end(&mut self) -> u64 {
        while !self.state.is_halted() {
            self.advance();
        }
        self.step
    }

    /// Move the cursor to `target`: forward by stepping, back by restoring
    /// the nearest checkpoint at or before it (or the start) first.
    pub fn seek(&mut self, target: u64) {
        if target < self.step {
            self.restore(target);
        }
        while self.step < target {
            self.advance();
        }
    }

    fn restore(&mut self, target: u64) {
        if let Some((&at, snap)) = self.checkpoints.range(..=target).next_back() {
            self.step = at;
            self.state = snap.state.clone();
            self.programs = snap.programs;
            if let (CacheMem::Owned(b, t), Some(saved)) = (&mut self.mem.cache, &snap.cache) {
                b.copy_from_slice(saved);
                t.mark_all();
            }
            self.mem.scratchpad.copy_from_slice(&snap.scratchpad);
            self.mem.sp_tree.mark_all();
            return;
        }
        self.step = 0;
        match &self.start {
            Start::Cache(key) => {
                self.state = State::cache(key).expect("checked");
                self.programs = programs_start();
                if let CacheMem::Owned(b, t) = &mut self.mem.cache {
                    b.fill(0);
                    *t = MerkleTree::empty(CACHE_DEPTH);
                }
            }
            Start::Hash(cache, input) => {
                self.state = State::hash(cache.programs.clone(), input);
                self.programs = cache.programs_hash;
            }
        }
        self.mem.scratchpad.fill(0);
        self.mem.sp_tree = MerkleTree::empty(SCRATCHPAD_DEPTH);
    }

    /// The witness of a halted state.
    fn halted_witness(&self) -> Witness {
        match self.state.phase {
            Phase::CacheDone => {
                Witness::CacheDone { cache: self.mem.tree(Region::Cache).root(), programs: self.programs }
            }
            Phase::Done { hash } => Witness::HashDone { hash },
            _ => unreachable!("halted"),
        }
    }

    /// The root of the cursor's state.
    pub fn root(&mut self) -> Root {
        self.mem.flush();
        let cache = self.mem.tree(Region::Cache).root();
        match self.state.phase {
            Phase::CacheDone => cache_end(&cache, &self.programs),
            Phase::Done { hash } => hash_end(&hash),
            _ => {
                let programs = core::mem::take(&mut self.state.superscalar);
                let root = state_root(&self.state, &self.programs, &cache, &self.mem.sp_tree.root());
                self.state.superscalar = programs;
                root
            }
        }
    }

    /// The root at `step`.
    pub fn root_at(&mut self, step: u64) -> Root {
        self.seek(step);
        self.root()
    }

    /// The witness of the step from the cursor (borsh of [`Witness`]), and
    /// take that step.
    pub fn step_witness(&mut self) -> Vec<u8> {
        self.auto_checkpoint();
        self.mem.flush();
        if self.state.is_halted() {
            let w = self.halted_witness();
            self.step += 1;
            return borsh::to_vec(&w).expect("encodes");
        }
        let kind = self.state.kind();
        let programs = core::mem::take(&mut self.state.superscalar);
        let pre = self.state.clone();
        self.state.superscalar = programs;

        let mut rec = Recording { inner: &self.mem, lines: BTreeMap::new(), openings: Vec::new() };
        step(&mut self.state, &mut rec);
        let Recording { lines, openings, .. } = rec;
        let [cache_proof, scratchpad_proof] = REGIONS.map(|region| {
            let indices: Vec<u32> = lines.keys().filter(|k| k.0 == slot(region)).map(|k| k.1).collect();
            if indices.is_empty() {
                Vec::new()
            } else {
                self.mem.tree(region).siblings(&indices)
            }
        });
        let w = Witness::Running(Box::new(StepWitness {
            state: pre,
            programs: self.programs,
            cache: self.mem.tree(Region::Cache).root(),
            scratchpad: self.mem.sp_tree.root(),
            superscalar: (kind == StepKind::LoopEnd).then(|| self.state.superscalar.clone()),
            openings,
            cache_proof,
            scratchpad_proof,
        }));
        for ((region, index), (line, written)) in lines {
            if written {
                self.mem.write(REGIONS[region as usize], index, &line);
            }
        }
        self.stepped(kind);
        borsh::to_vec(&w).expect("encodes")
    }

    /// The witness of step `step` (from the state at `step` to the one
    /// after); leaves the cursor at `step + 1`.
    pub fn witness_at(&mut self, step: u64) -> Vec<u8> {
        self.seek(step);
        self.step_witness()
    }

    /// The commitments `(cache root, programs hash)` a halted cache part
    /// ends with, which a cache claim names.
    pub fn cache_commit(&mut self) -> Option<(Hash, Hash)> {
        if self.state.phase != Phase::CacheDone {
            return None;
        }
        self.mem.flush();
        Some((self.mem.tree(Region::Cache).root(), self.programs))
    }

    /// The finished cache of a halted cache part.
    pub fn into_sealed(mut self) -> Option<SealedCache> {
        if self.state.phase != Phase::CacheDone {
            return None;
        }
        self.mem.flush();
        let CacheMem::Owned(memory, tree) = self.mem.cache else { return None };
        Some(SealedCache { memory, tree, programs: self.state.superscalar, programs_hash: self.programs })
    }
}
