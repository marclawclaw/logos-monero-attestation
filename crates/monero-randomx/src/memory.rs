//! The step machine's memory: two regions of 64-byte lines.
//!
//! Every memory access of a step goes through [`Memory`], a line at a time,
//! so the same steps can run on full memory (watchers, [`FullMemory`]) or on
//! lines supplied with Merkle proofs (the guest).

use alloc::{vec, vec::Vec};

/// Bytes in a line.
pub const LINE_SIZE: usize = 64;
/// A 64-byte line.
pub type Line = [u8; LINE_SIZE];

/// Lines in the cache: 256 MiB.
pub const CACHE_LINES: u32 = 4_194_304;
/// Lines in the scratchpad: 2 MiB.
pub const SCRATCHPAD_LINES: u32 = 32_768;

/// A memory region.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Region {
    /// The Argon2d cache, [`CACHE_LINES`] lines. Written by the cache part,
    /// read by the hash part.
    Cache,
    /// The VM scratchpad, [`SCRATCHPAD_LINES`] lines. Used by the hash part
    /// only; it starts as zeros.
    Scratchpad,
}

impl Region {
    /// The number of lines in the region.
    pub const fn lines(self) -> u32 {
        match self {
            Region::Cache => CACHE_LINES,
            Region::Scratchpad => SCRATCHPAD_LINES,
        }
    }
}

/// Line-granular memory. `index` is always below the region's
/// [`Region::lines`].
pub trait Memory {
    /// Read line `index` of `region`.
    fn read(&mut self, region: Region, index: u32) -> Line;
    /// Overwrite line `index` of `region`.
    fn write(&mut self, region: Region, index: u32, line: &Line);
}

fn line_of(bytes: &[u8], index: u32) -> Line {
    let at = index as usize * LINE_SIZE;
    bytes[at..at + LINE_SIZE].try_into().expect("64")
}

fn set_line(bytes: &mut [u8], index: u32, line: &Line) {
    let at = index as usize * LINE_SIZE;
    bytes[at..at + LINE_SIZE].copy_from_slice(line);
}

/// Both regions in full, zero-initialised: 258 MiB.
pub struct FullMemory {
    /// The cache region's bytes.
    pub cache: Vec<u8>,
    /// The scratchpad region's bytes.
    pub scratchpad: Vec<u8>,
}

impl FullMemory {
    /// Zeroed memory.
    pub fn new() -> Self {
        Self {
            cache: vec![0; CACHE_LINES as usize * LINE_SIZE],
            scratchpad: vec![0; SCRATCHPAD_LINES as usize * LINE_SIZE],
        }
    }
}

impl Default for FullMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl Memory for FullMemory {
    fn read(&mut self, region: Region, index: u32) -> Line {
        match region {
            Region::Cache => line_of(&self.cache, index),
            Region::Scratchpad => line_of(&self.scratchpad, index),
        }
    }

    fn write(&mut self, region: Region, index: u32, line: &Line) {
        match region {
            Region::Cache => set_line(&mut self.cache, index, line),
            Region::Scratchpad => set_line(&mut self.scratchpad, index, line),
        }
    }
}

/// A borrowed, read-only cache and an owned scratchpad: the memory of the
/// hash part, which never writes the cache.
pub struct LightMemory<'a> {
    cache: &'a [u8],
    /// The scratchpad region's bytes.
    pub scratchpad: Vec<u8>,
}

impl<'a> LightMemory<'a> {
    /// A zeroed scratchpad over `cache` (`CACHE_LINES * 64` bytes).
    pub fn new(cache: &'a [u8]) -> Self {
        assert_eq!(cache.len(), CACHE_LINES as usize * LINE_SIZE, "cache size");
        Self { cache, scratchpad: vec![0; SCRATCHPAD_LINES as usize * LINE_SIZE] }
    }
}

impl Memory for LightMemory<'_> {
    fn read(&mut self, region: Region, index: u32) -> Line {
        match region {
            Region::Cache => line_of(self.cache, index),
            Region::Scratchpad => line_of(&self.scratchpad, index),
        }
    }

    fn write(&mut self, region: Region, index: u32, line: &Line) {
        match region {
            Region::Cache => panic!("the hash part never writes the cache"),
            Region::Scratchpad => set_line(&mut self.scratchpad, index, line),
        }
    }
}

/// The 64-bit little-endian word `i` (0 to 7) of a line.
pub fn word(line: &Line, i: usize) -> u64 {
    u64::from_le_bytes(line[8 * i..8 * i + 8].try_into().expect("8"))
}

/// A line's eight words.
pub fn words(line: &Line) -> [u64; 8] {
    core::array::from_fn(|i| word(line, i))
}

/// A line from eight words.
pub fn from_words(w: &[u64; 8]) -> Line {
    let mut line = [0u8; LINE_SIZE];
    for (i, x) in w.iter().enumerate() {
        line[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
    }
    line
}
