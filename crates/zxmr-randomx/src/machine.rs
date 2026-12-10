//! RandomX light mode as a step machine.
//!
//! [`State`] is small plain data; [`step`] advances it by one bounded piece
//! of work, reading and writing memory only through [`Memory`]. A run is a
//! sequence of states from a start state to a halted one, and a halted state
//! steps to itself.
//!
//! The computation is split in two parts:
//!
//! * **The cache part**, from [`State::cache`]: Argon2d fills the cache, one
//!   block per step ([`ARGON_STEPS`] steps), then the 8 SuperscalarHash
//!   programs are generated, one per step. It halts in
//!   [`Phase::CacheDone`] with the programs in [`State::superscalar`].
//! * **The hash part**, from [`State::hash`]: it reads the cache and the
//!   programs, and halts in [`Phase::Done`] with the hash.
//!
//! The superscalar programs live in [`State`] rather than in memory: every
//! dataset item (one per VM loop iteration) runs all eight, so a step would
//! otherwise need some 30 KB of witness for them. They are constant for the
//! whole hash part, so a commitment can hash them once and carry the digest.
//!
//! The steps, and the most memory each touches (in 64-byte lines):
//!
//! | Step | Work | Reads | Writes |
//! |---|---|---:|---:|
//! | [`StepKind::ArgonBlock`] | one Argon2d block (blocks 0 and 1 from `H0`) | 48 | 16 |
//! | [`StepKind::Superscalar`] | generate one SuperscalarHash program | 0 | 0 |
//! | [`StepKind::HashInput`] | `Hash512(input)` | 0 | 0 |
//! | [`StepKind::FillScratchpad`] | [`FILL_CHUNK_LINES`] lines of `AesGenerator1R` | 0 | [`FILL_CHUNK_LINES`] |
//! | [`StepKind::GenerateProgram`] | `AesGenerator4R` program and configuration | 0 | 0 |
//! | [`StepKind::LoopStart`] | loop steps 1-3 (spec 4.6.2) | 2 | 0 |
//! | [`StepKind::Instruction`] | one VM instruction | 1 | 1 |
//! | [`StepKind::LoopEnd`] | loop steps 5-13, with the dataset item from 8 cache lines | 8 | 2 |
//! | [`StepKind::ProgramEnd`] | `Hash512` of the register file | 0 | 0 |
//! | [`StepKind::HashScratchpad`] | [`HASH_CHUNK_LINES`] lines of `AesHash1R` | [`HASH_CHUNK_LINES`] | 0 |
//! | [`StepKind::Finalize`] | `AesHash1R`'s final rounds and `Hash256` | 0 | 0 |
//!
//! A step's accesses come in a fixed order, and some addresses depend on
//! earlier reads of the same step: the Argon2d reference block on the
//! previous block's first word, each cache line of a dataset item on the
//! previous superscalar program's output. Argon2d reads the previous, the
//! reference and (from the second pass) the current block, 16 lines each. A
//! step may touch one line twice: [`StepKind::LoopStart`]'s two lines can be
//! the same, and so can [`StepKind::LoopEnd`]'s two writes (integer line
//! first, float line last). An [`StepKind::Instruction`] reads one line for a
//! memory operand, or reads and rewrites one line for `ISTORE`.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};

use crate::{
    aes,
    argon2::{self, ARGON_BLOCKS, ARGON_PASSES, BLOCK_WORDS},
    blake2b::{self, Blake2Generator},
    memory::{from_words, word, words, Line, Memory, Region, CACHE_LINES, SCRATCHPAD_LINES},
    superscalar,
    vm::{
        self, Config, Machine, Program, Registers, CACHE_LINE_ALIGN_MASK, L3_MASK64, PROGRAM_COUNT, PROGRAM_ITERATIONS,
        PROGRAM_SIZE,
    },
};

/// The longest key the cache part takes. RandomX's `Blake2Generator` reads at
/// most 60 bytes of it; Monero's keys are 32-byte block hashes.
pub const MAX_KEY_LEN: usize = 60;
/// SuperscalarHash programs, one per cache access of a dataset item
/// (`RANDOMX_CACHE_ACCESSES`).
pub const CACHE_ACCESSES: usize = 8;
/// Argon2d steps of the cache part, one per block of every pass.
pub const ARGON_STEPS: u32 = ARGON_BLOCKS * ARGON_PASSES;
/// Scratchpad lines `AesGenerator1R` writes per step.
pub const FILL_CHUNK_LINES: u32 = 256;
/// Scratchpad lines `AesHash1R` reads per step.
pub const HASH_CHUNK_LINES: u32 = 256;

const _: () =
    assert!(SCRATCHPAD_LINES.is_multiple_of(FILL_CHUNK_LINES) && SCRATCHPAD_LINES.is_multiple_of(HASH_CHUNK_LINES));

const SUPERSCALAR_MUL0: u64 = 6364136223846793005;
const SUPERSCALAR_ADD: [u64; 7] = [
    9298411001130361340,
    12065312585734608966,
    9306329213124626780,
    5281919268842080866,
    10536153434571861004,
    3398623926847679864,
    9549104520008361294,
];

/// Where a run is, and what its next step does.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Phase {
    /// Cache part: fill Argon2d block `block % ARGON_BLOCKS` of pass
    /// `block / ARGON_BLOCKS`.
    Argon {
        /// Blocks done so far, over all passes.
        block: u32,
    },
    /// Cache part: generate SuperscalarHash program `index`.
    Superscalar {
        /// Programs done so far.
        index: u8,
    },
    /// The cache part has halted.
    CacheDone,
    /// Hash part: `seed = Hash512(input)`.
    HashInput,
    /// Hash part: fill scratchpad lines from `line` with `AesGenerator1R`.
    FillScratchpad {
        /// Lines done so far.
        line: u32,
    },
    /// Hash part: generate program `program_index` from `seed`.
    GenerateProgram,
    /// Hash part: start loop iteration `ic`.
    LoopStart,
    /// Hash part: execute instruction `ip`.
    Instruction,
    /// Hash part: finish loop iteration `ic`.
    LoopEnd,
    /// Hash part: `seed = Hash512(registers)` between programs.
    ProgramEnd,
    /// Hash part: hash scratchpad lines from `line` with `AesHash1R`.
    HashScratchpad {
        /// Lines done so far.
        line: u32,
    },
    /// Hash part: the final rounds and `Hash256`.
    Finalize,
    /// The hash part has halted with the RandomX hash.
    Done {
        /// The result `R`.
        hash: [u8; 32],
    },
}

/// The kind of work a step does, for counting and for sizing witnesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StepKind {
    /// One Argon2d block.
    ArgonBlock,
    /// One SuperscalarHash program generated.
    Superscalar,
    /// `Hash512` of the input.
    HashInput,
    /// A chunk of `AesGenerator1R`.
    FillScratchpad,
    /// A VM program generated.
    GenerateProgram,
    /// The start of a loop iteration.
    LoopStart,
    /// One VM instruction.
    Instruction,
    /// The end of a loop iteration, with its dataset item.
    LoopEnd,
    /// `Hash512` between programs.
    ProgramEnd,
    /// A chunk of `AesHash1R`.
    HashScratchpad,
    /// The final hash.
    Finalize,
    /// A halted state stepping to itself.
    Halted,
}

impl StepKind {
    /// Every kind, in run order.
    pub const ALL: [StepKind; 12] = [
        StepKind::ArgonBlock,
        StepKind::Superscalar,
        StepKind::HashInput,
        StepKind::FillScratchpad,
        StepKind::GenerateProgram,
        StepKind::LoopStart,
        StepKind::Instruction,
        StepKind::LoopEnd,
        StepKind::ProgramEnd,
        StepKind::HashScratchpad,
        StepKind::Finalize,
        StepKind::Halted,
    ];
}

/// The machine's state, without its memory.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct State {
    /// What the next step does.
    pub phase: Phase,
    /// Cache part: the key `K` (at most [`MAX_KEY_LEN`] bytes).
    pub key: Vec<u8>,
    /// Cache part: the generator of the superscalar programs.
    pub generator: Blake2Generator,
    /// The SuperscalarHash programs: built by the cache part, read by every
    /// dataset item of the hash part.
    pub superscalar: Vec<superscalar::Program>,
    /// Hash part: the input `H`, until it is hashed (then empty).
    pub input: Vec<u8>,
    /// Hash part: the `AesGenerator1R` state while filling the scratchpad,
    /// then the seed of the next program.
    pub seed: [u8; 64],
    /// Hash part: the `AesHash1R` state.
    pub hash_state: [u8; 64],
    /// Hash part: the current program, 0 to 7.
    pub program_index: u8,
    /// Hash part: the current program.
    pub program: Program,
    /// Hash part: its configuration.
    pub config: Config,
    /// Hash part: the registers.
    pub regs: Registers,
    /// Hash part: the rounding mode, 0 to 3. It carries over between
    /// programs.
    pub fprc: u8,
    /// Hash part: the dataset address read at the end of this iteration.
    pub ma: u32,
    /// Hash part: the dataset address read at the end of the next iteration.
    pub mx: u32,
    /// Hash part: the scratchpad address the integer registers load from.
    pub sp_addr0: u32,
    /// Hash part: the scratchpad address the float registers load from.
    pub sp_addr1: u32,
    /// Hash part: the loop iteration, 0 to 2047.
    pub ic: u32,
    /// Hash part: the next instruction, 0 to 255.
    pub ip: u32,
}

impl State {
    fn empty(phase: Phase) -> Self {
        Self {
            phase,
            key: Vec::new(),
            generator: Blake2Generator::new(&[], 0),
            superscalar: Vec::new(),
            input: Vec::new(),
            seed: [0; 64],
            hash_state: [0; 64],
            program_index: 0,
            program: Program::default(),
            config: Config::default(),
            regs: Registers::default(),
            fprc: 0,
            ma: 0,
            mx: 0,
            sp_addr0: 0,
            sp_addr1: 0,
            ic: 0,
            ip: 0,
        }
    }

    /// The start of the cache part for `key`, or `None` if the key is longer
    /// than [`MAX_KEY_LEN`]. Memory is expected zeroed but is never read
    /// before it is written.
    pub fn cache(key: &[u8]) -> Option<Self> {
        if key.len() > MAX_KEY_LEN {
            return None;
        }
        let mut s = Self::empty(Phase::Argon { block: 0 });
        s.key = key.to_vec();
        s.generator = Blake2Generator::new(key, 0);
        Some(s)
    }

    /// The start of the hash part for `input`, given the cache part's
    /// superscalar programs. The cache region must hold the cache part's
    /// result and the scratchpad must be zeroed (it is written before it is
    /// read, but a commitment fixes its starting root).
    pub fn hash(superscalar: Vec<superscalar::Program>, input: &[u8]) -> Self {
        assert_eq!(superscalar.len(), CACHE_ACCESSES, "eight superscalar programs");
        let mut s = Self::empty(Phase::HashInput);
        s.superscalar = superscalar;
        s.input = input.to_vec();
        s
    }

    /// The start of the hash part for `input`, without the superscalar
    /// programs: the state a commitment hashes, the programs being committed
    /// apart ([`crate::commit`]).
    pub fn hash_start(input: &[u8]) -> Self {
        let mut s = Self::empty(Phase::HashInput);
        s.input = input.to_vec();
        s
    }

    /// Whether the state is one [`step`] runs without going out of bounds:
    /// counters, indices and the current program in range. Every state of a
    /// run from [`State::cache`] or [`State::hash`] is; the guest refuses to
    /// step any other.
    pub fn is_well_formed(&self) -> bool {
        let program = self.program.instructions.len() == PROGRAM_SIZE
            && self.program.branch_targets.len() == PROGRAM_SIZE
            && self.program.branch_targets.iter().all(|&t| (-1..PROGRAM_SIZE as i16 - 1).contains(&t))
            && self.config.read_reg.iter().all(|&r| r < 8)
            && self.config.dataset_offset <= vm::DATASET_EXTRA_ITEMS * 64
            && self.ic < PROGRAM_ITERATIONS
            && self.program_index < PROGRAM_COUNT;
        let phase = match self.phase {
            Phase::Argon { block } => block < ARGON_STEPS,
            Phase::Superscalar { index } => (index as usize) < CACHE_ACCESSES,
            Phase::FillScratchpad { line } => line < SCRATCHPAD_LINES && line.is_multiple_of(FILL_CHUNK_LINES),
            Phase::HashScratchpad { line } => line < SCRATCHPAD_LINES && line.is_multiple_of(HASH_CHUNK_LINES),
            Phase::LoopStart | Phase::LoopEnd => program,
            Phase::Instruction => program && (self.ip as usize) < PROGRAM_SIZE,
            Phase::ProgramEnd => self.program_index < PROGRAM_COUNT,
            Phase::HashInput | Phase::GenerateProgram | Phase::Finalize | Phase::CacheDone | Phase::Done { .. } => true,
        };
        phase && self.key.len() <= MAX_KEY_LEN && self.fprc < 4
    }

    /// Whether the run has halted.
    pub fn is_halted(&self) -> bool {
        matches!(self.phase, Phase::CacheDone | Phase::Done { .. })
    }

    /// The hash, once the hash part has halted.
    pub fn result(&self) -> Option<[u8; 32]> {
        match self.phase {
            Phase::Done { hash } => Some(hash),
            _ => None,
        }
    }

    /// The kind of the next step.
    pub fn kind(&self) -> StepKind {
        match self.phase {
            Phase::Argon { .. } => StepKind::ArgonBlock,
            Phase::Superscalar { .. } => StepKind::Superscalar,
            Phase::HashInput => StepKind::HashInput,
            Phase::FillScratchpad { .. } => StepKind::FillScratchpad,
            Phase::GenerateProgram => StepKind::GenerateProgram,
            Phase::LoopStart => StepKind::LoopStart,
            Phase::Instruction => StepKind::Instruction,
            Phase::LoopEnd => StepKind::LoopEnd,
            Phase::ProgramEnd => StepKind::ProgramEnd,
            Phase::HashScratchpad { .. } => StepKind::HashScratchpad,
            Phase::Finalize => StepKind::Finalize,
            Phase::CacheDone | Phase::Done { .. } => StepKind::Halted,
        }
    }
}

/// Advance `s` by one step. A halted state is left unchanged.
pub fn step<M: Memory>(s: &mut State, mem: &mut M) {
    match s.phase {
        Phase::Argon { block } => {
            argon_block(s, mem, block);
            s.phase = if block + 1 == ARGON_STEPS {
                Phase::Superscalar { index: 0 }
            } else {
                Phase::Argon { block: block + 1 }
            };
        }
        Phase::Superscalar { index } => {
            let prog = superscalar::generate(&mut s.generator);
            s.superscalar.push(prog);
            s.phase = if index as usize + 1 == CACHE_ACCESSES {
                Phase::CacheDone
            } else {
                Phase::Superscalar { index: index + 1 }
            };
        }
        Phase::HashInput => {
            s.seed = blake2b::hash512(&s.input);
            s.input = Vec::new();
            s.phase = Phase::FillScratchpad { line: 0 };
        }
        Phase::FillScratchpad { line } => {
            let mut gen = aes::state_from_bytes(&s.seed);
            for i in line..line + FILL_CHUNK_LINES {
                mem.write(Region::Scratchpad, i, &aes::fill_1r(&mut gen));
            }
            s.seed = aes::state_to_bytes(&gen);
            let line = line + FILL_CHUNK_LINES;
            s.phase = if line == SCRATCHPAD_LINES { Phase::GenerateProgram } else { Phase::FillScratchpad { line } };
        }
        Phase::GenerateProgram => {
            let g = vm::generate(&s.seed);
            s.program = g.program;
            s.config = g.config;
            s.regs.r = [0; 8];
            s.regs.a = g.a;
            s.ma = g.ma;
            s.mx = g.mx;
            s.sp_addr0 = g.mx;
            s.sp_addr1 = g.ma;
            s.ic = 0;
            s.phase = Phase::LoopStart;
        }
        Phase::LoopStart => {
            loop_start(s, mem);
            s.ip = 0;
            s.phase = Phase::Instruction;
        }
        Phase::Instruction => {
            let mut m = Machine { regs: &mut s.regs, fprc: &mut s.fprc, config: &s.config };
            let next = m.execute(&s.program, s.ip as usize, mem);
            s.ip = next as u32;
            if next == PROGRAM_SIZE {
                s.phase = Phase::LoopEnd;
            }
        }
        Phase::LoopEnd => {
            loop_end(s, mem);
            s.ic += 1;
            s.phase = if s.ic < PROGRAM_ITERATIONS {
                Phase::LoopStart
            } else if s.program_index + 1 < PROGRAM_COUNT {
                Phase::ProgramEnd
            } else {
                Phase::HashScratchpad { line: 0 }
            };
        }
        Phase::ProgramEnd => {
            s.seed = blake2b::hash512(&s.regs.to_bytes());
            s.program_index += 1;
            s.phase = Phase::GenerateProgram;
        }
        Phase::HashScratchpad { line } => {
            let mut h = if line == 0 { aes::hash_1r_init() } else { aes::state_from_bytes(&s.hash_state) };
            for i in line..line + HASH_CHUNK_LINES {
                aes::hash_1r_absorb(&mut h, &mem.read(Region::Scratchpad, i));
            }
            s.hash_state = aes::state_to_bytes(&h);
            let line = line + HASH_CHUNK_LINES;
            s.phase = if line == SCRATCHPAD_LINES { Phase::Finalize } else { Phase::HashScratchpad { line } };
        }
        Phase::Finalize => {
            let out = aes::hash_1r_finish(&aes::state_from_bytes(&s.hash_state));
            s.regs.a = core::array::from_fn(|i| {
                core::array::from_fn(|j| u64::from_le_bytes(out[16 * i + 8 * j..][..8].try_into().expect("8")))
            });
            s.phase = Phase::Done { hash: blake2b::hash256(&s.regs.to_bytes()) };
        }
        Phase::CacheDone | Phase::Done { .. } => {}
    }
}

fn read_block<M: Memory>(mem: &mut M, index: u32) -> argon2::Block {
    let mut b = [0u64; BLOCK_WORDS];
    for j in 0..16 {
        let line = mem.read(Region::Cache, index * 16 + j);
        b[8 * j as usize..8 * j as usize + 8].copy_from_slice(&words(&line));
    }
    b
}

fn write_block<M: Memory>(mem: &mut M, index: u32, b: &argon2::Block) {
    for j in 0..16 {
        let w: &[u64; 8] = b[8 * j as usize..8 * j as usize + 8].try_into().expect("8");
        mem.write(Region::Cache, index * 16 + j, &from_words(w));
    }
}

fn argon_block<M: Memory>(s: &State, mem: &mut M, block: u32) {
    let (pass, index) = (block / ARGON_BLOCKS, block % ARGON_BLOCKS);
    let next = if block < 2 {
        argon2::first_block(&argon2::initial_hash(&s.key), block)
    } else {
        let prev = read_block(mem, argon2::previous_index(index));
        let reference = read_block(mem, argon2::reference_index(pass, index, prev[0]));
        // From the second pass on, the new block is XORed over the old one.
        let mut next = if pass == 0 { [0; BLOCK_WORDS] } else { read_block(mem, index) };
        argon2::fill_block(&prev, &reference, &mut next, pass != 0);
        next
    };
    write_block(mem, index, &next);
}

fn loop_start<M: Memory>(s: &mut State, mem: &mut M) {
    let rr = s.config.read_reg;
    let sp_mix = s.regs.r[rr[0] as usize] ^ s.regs.r[rr[1] as usize];
    s.sp_addr0 = (s.sp_addr0 ^ sp_mix as u32) & L3_MASK64;
    s.sp_addr1 = (s.sp_addr1 ^ (sp_mix >> 32) as u32) & L3_MASK64;
    let line = mem.read(Region::Scratchpad, s.sp_addr0 / 64);
    for (i, r) in s.regs.r.iter_mut().enumerate() {
        *r ^= word(&line, i);
    }
    let line = mem.read(Region::Scratchpad, s.sp_addr1 / 64);
    vm::load_float_registers(&mut s.regs, &s.config, &line);
}

fn loop_end<M: Memory>(s: &mut State, mem: &mut M) {
    let rr = s.config.read_reg;
    s.mx ^= (s.regs.r[rr[2] as usize] ^ s.regs.r[rr[3] as usize]) as u32;
    s.mx &= CACHE_LINE_ALIGN_MASK;
    let item_number = ((s.config.dataset_offset + s.ma as u64) / 64) as u32;
    let item = dataset_item(mem, &s.superscalar, item_number as u64);
    for (r, x) in s.regs.r.iter_mut().zip(item) {
        *r ^= x;
    }
    core::mem::swap(&mut s.mx, &mut s.ma);
    mem.write(Region::Scratchpad, s.sp_addr1 / 64, &from_words(&s.regs.r));
    let floats = vm::mix_float_registers(&mut s.regs);
    mem.write(Region::Scratchpad, s.sp_addr0 / 64, &floats);
    s.sp_addr0 = 0;
    s.sp_addr1 = 0;
}

/// Dataset item `item_number`, computed from the cache in light mode
/// (`initDatasetItem`): 8 cache lines, each mixed in after one superscalar
/// program.
pub fn dataset_item<M: Memory>(mem: &mut M, programs: &[superscalar::Program], item_number: u64) -> [u64; 8] {
    let mut rl = [0u64; 8];
    rl[0] = (item_number + 1).wrapping_mul(SUPERSCALAR_MUL0);
    for i in 1..8 {
        rl[i] = rl[0] ^ SUPERSCALAR_ADD[i - 1];
    }
    let mut register_value = item_number;
    for prog in programs {
        let line: Line = mem.read(Region::Cache, (register_value % CACHE_LINES as u64) as u32);
        superscalar::execute(&mut rl, prog);
        for (q, r) in rl.iter_mut().enumerate() {
            *r ^= word(&line, q);
        }
        register_value = rl[prog.address_register as usize];
    }
    rl
}
