//! The one-step check: a step run from a state committed by a root, with
//! the memory it touches supplied as a Merkle multiproof.
//!
//! A [`Witness`] for a running state carries:
//!
//! * the small state, the programs hash and the two region roots, which must
//!   hash to the agreed root ([`crate::commit::state_root`]);
//! * an [`Opening`] for each line the step touches, in the order the step
//!   first touches it: the line itself if it is first read, or only its
//!   leaf hash if it is first written (its old content is never used);
//! * per region, the multiproof siblings ([`crate::merkle::roots`]) of the
//!   lines touched there, sorted by index.
//!
//! [`WitnessMemory`] serves the step's reads from the openings and keeps its
//! writes; a line touched again is served from what the step already saw or
//! wrote, so a line read twice, read then rewritten (`ISTORE`) or written
//! twice (a loop end whose two lines are one) needs one opening. Addresses
//! that depend on earlier reads (Argon2d's reference block, a dataset item's
//! cache lines) come out of the step itself, so the witness names no
//! address. After the step, the multiproof turns the old leaves into the
//! region's old root, which must be the committed one, and the new leaves
//! into the new root. Until then nothing read is trusted, but the step is
//! deterministic and only the roots decide.
//!
//! A loop end of the hash part, the only step that reads the eight
//! superscalar programs, takes them from the caller, not the witness: the
//! attestation stores them with the cache claim the hash part starts from,
//! so that a loop end's witness is some 9 KB instead of 40 KB. They must
//! hash to the state's programs hash.
//!
//! A halted state's witness is what its canonical root commits to; the step
//! returns the same root.

use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};

use borsh::{BorshDeserialize, BorshSerialize};

use crate::{
    commit::{cache_end, hash_end, programs_next, state_root, Root},
    machine::{step, Phase, State, StepKind, CACHE_ACCESSES},
    memory::{Line, Memory, Region},
    merkle::{self, Hash, Touched, CACHE_DEPTH, SCRATCHPAD_DEPTH},
    superscalar::{self, op, SUPERSCALAR_MAX_SIZE},
};

/// How a step first touches a line.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Opening {
    /// First read: the line.
    Line(Line),
    /// First written: the leaf hash of what it held.
    Leaf(Hash),
}

/// The witness of one step.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Witness {
    /// A halted cache part: its cache root and programs hash.
    CacheDone {
        /// The cache's Merkle root.
        cache: Hash,
        /// Its programs hash.
        programs: Hash,
    },
    /// A halted hash part: its result.
    HashDone {
        /// `R`.
        hash: [u8; 32],
    },
    /// A running state and what its step touches.
    Running(Box<StepWitness>),
}

/// The witness of a running state's step.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StepWitness {
    /// The small state, its `superscalar` empty.
    pub state: State,
    /// The programs hash.
    pub programs: Hash,
    /// The cache's Merkle root.
    pub cache: Hash,
    /// The scratchpad's Merkle root.
    pub scratchpad: Hash,
    /// The lines touched, in first-touch order.
    pub openings: Vec<Opening>,
    /// The cache's multiproof siblings.
    pub cache_proof: Vec<Hash>,
    /// The scratchpad's multiproof siblings.
    pub scratchpad_proof: Vec<Hash>,
}

/// Why a witness was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepError {
    /// The bytes do not decode as a [`Witness`].
    Decode,
    /// The witness does not hash to the root it is checked against.
    WrongRoot,
    /// The state is not one a run reaches ([`State::is_well_formed`]), or
    /// carries its programs inline.
    BadState,
    /// No programs for a loop end, or not the committed ones.
    BadPrograms,
    /// Openings missing, left over, or a leaf hash where the step reads.
    BadOpenings,
    /// A multiproof does not match its region's root.
    BadProof,
}

fn slot(region: Region) -> u8 {
    match region {
        Region::Cache => 0,
        Region::Scratchpad => 1,
    }
}

/// A line the step touched: its leaf hash before the step, what it holds
/// now, and whether the step wrote it.
struct Entry {
    old: Hash,
    current: Line,
    written: bool,
}

/// A [`Memory`] over a witness's openings. Errors are recorded, not raised:
/// [`WitnessMemory::finish`] reports them once the step is done.
pub struct WitnessMemory<'a> {
    openings: &'a [Opening],
    next: usize,
    lines: BTreeMap<(u8, u32), Entry>,
    error: bool,
}

impl<'a> WitnessMemory<'a> {
    /// Memory serving `openings` in order.
    pub fn new(openings: &'a [Opening]) -> Self {
        Self { openings, next: 0, lines: BTreeMap::new(), error: false }
    }

    /// The entry of a line, opening it on first touch; `None` (and an error
    /// recorded) if the index is out of range or the opening is missing or a
    /// leaf hash where the step reads.
    fn touch(&mut self, region: Region, index: u32, read: bool) -> Option<&mut Entry> {
        if index >= region.lines() {
            self.error = true;
            return None;
        }
        let key = (slot(region), index);
        if !self.lines.contains_key(&key) {
            let entry = match self.openings.get(self.next) {
                Some(Opening::Line(l)) => Entry { old: merkle::leaf(l), current: *l, written: false },
                Some(Opening::Leaf(h)) if !read => Entry { old: *h, current: [0; 64], written: false },
                _ => {
                    self.error = true;
                    return None;
                }
            };
            self.next += 1;
            self.lines.insert(key, entry);
        }
        self.lines.get_mut(&key)
    }

    /// The step is done: the leaves it touched per region (cache, then
    /// scratchpad), sorted by index, or `Err` if an opening was missing,
    /// misused or left over.
    pub fn finish(self) -> Result<[Vec<Touched>; 2], StepError> {
        if self.error || self.next != self.openings.len() {
            return Err(StepError::BadOpenings);
        }
        let mut out = [Vec::new(), Vec::new()];
        for ((region, index), e) in self.lines {
            let new = e.written.then(|| merkle::leaf(&e.current));
            out[region as usize].push(Touched { index, old: e.old, new });
        }
        Ok(out)
    }
}

impl Memory for WitnessMemory<'_> {
    fn read(&mut self, region: Region, index: u32) -> Line {
        self.touch(region, index, true).map_or([0; 64], |e| e.current)
    }

    fn write(&mut self, region: Region, index: u32, line: &Line) {
        if let Some(e) = self.touch(region, index, false) {
            e.current = *line;
            e.written = true;
        }
    }
}

/// Whether `programs` are eight superscalar programs [`superscalar::execute`]
/// runs without going out of bounds.
pub fn programs_well_formed(programs: &[superscalar::Program]) -> bool {
    programs.len() == CACHE_ACCESSES
        && programs.iter().all(|p| {
            p.instructions.len() <= SUPERSCALAR_MAX_SIZE
                && p.address_register < 8
                && p.instructions.iter().all(|i| i.opcode <= op::IMUL_RCP && i.dst < 8 && i.src < 8)
                && p.instructions.iter().filter(|i| i.opcode == op::IMUL_RCP).count() == p.reciprocals.len()
        })
}

/// A region's new root after a step, from the leaves it touched and its
/// multiproof, checked against its old root. An untouched region keeps its
/// root and takes no siblings.
fn region_root(depth: u32, old: &Hash, touched: &[Touched], proof: &[Hash]) -> Result<Hash, StepError> {
    if touched.is_empty() {
        return if proof.is_empty() { Ok(*old) } else { Err(StepError::BadProof) };
    }
    match merkle::roots(depth, touched, proof) {
        Some((before, after)) if before == *old => Ok(after),
        _ => Err(StepError::BadProof),
    }
}

/// One step from the state committed by `root`, with the witness `bytes`
/// (borsh of [`Witness`]): the root of the next state. A halted root steps to
/// itself. `Err` if the witness does not match `root`.
///
/// `programs` gives the cache's eight superscalar programs; it is called
/// only for a loop end of the hash part, the one step that reads them, and
/// what it gives must be well formed and hash to the state's programs hash.
pub fn verified_step(
    root: &Root,
    bytes: &[u8],
    programs: impl FnOnce() -> Option<Vec<superscalar::Program>>,
) -> Result<Root, StepError> {
    let w: Witness = borsh::from_slice(bytes).map_err(|_| StepError::Decode)?;
    let w = match w {
        Witness::CacheDone { cache, programs } => {
            return if cache_end(&cache, &programs) == *root { Ok(*root) } else { Err(StepError::WrongRoot) };
        }
        Witness::HashDone { hash } => {
            return if hash_end(&hash) == *root { Ok(*root) } else { Err(StepError::WrongRoot) };
        }
        Witness::Running(w) => *w,
    };
    let StepWitness { mut state, programs: programs_hash, cache, scratchpad, openings, cache_proof, scratchpad_proof } =
        w;
    if state.is_halted() || !state.superscalar.is_empty() || !state.is_well_formed() {
        return Err(StepError::BadState);
    }
    if state_root(&state, &programs_hash, &cache, &scratchpad) != *root {
        return Err(StepError::WrongRoot);
    }
    let kind = state.kind();
    if kind == StepKind::LoopEnd {
        match programs() {
            Some(p) if programs_well_formed(&p) && crate::commit::programs_hash(&p) == programs_hash => {
                state.superscalar = p;
            }
            _ => return Err(StepError::BadPrograms),
        }
    }

    let mut mem = WitnessMemory::new(&openings);
    step(&mut state, &mut mem);
    let [cache_touched, scratchpad_touched] = mem.finish()?;
    let cache = region_root(CACHE_DEPTH, &cache, &cache_touched, &cache_proof)?;
    let scratchpad = region_root(SCRATCHPAD_DEPTH, &scratchpad, &scratchpad_touched, &scratchpad_proof)?;

    // A superscalar step pushed one program: chain it into the hash.
    let programs = match kind {
        StepKind::Superscalar => programs_next(&programs_hash, state.superscalar.last().expect("a program")),
        _ => programs_hash,
    };
    state.superscalar = Vec::new();
    Ok(match state.phase {
        Phase::CacheDone => cache_end(&cache, &programs),
        Phase::Done { hash } => hash_end(&hash),
        _ => state_root(&state, &programs, &cache, &scratchpad),
    })
}
