//! The RandomX virtual machine: program generation and configuration
//! (`virtual_machine.cpp`), and the semantics of each instruction
//! (`bytecode_machine.cpp`), one instruction at a time.
//!
//! Floating-point registers hold `u64` bit patterns and every operation goes
//! through [`crate::softfloat`] in the rounding mode `fprc`.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};

use crate::{
    aes,
    memory::{from_words, word, Memory, Region, LINE_SIZE},
    softfloat::{self, Rounding},
    superscalar::{is_zero_or_power_of_2, mulh, reciprocal, sign_extend, smulh},
};

/// Instructions in a program (`RANDOMX_PROGRAM_SIZE`).
pub const PROGRAM_SIZE: usize = 256;
/// Loop iterations per program (`RANDOMX_PROGRAM_ITERATIONS`).
pub const PROGRAM_ITERATIONS: u32 = 2048;
/// Programs per hash (`RANDOMX_PROGRAM_COUNT`).
pub const PROGRAM_COUNT: u8 = 8;
/// Bytes `AesGenerator4R` produces for a program: 128 bytes of entropy and
/// 8 bytes per instruction.
pub const PROGRAM_BYTES: usize = 128 + 8 * PROGRAM_SIZE;

const SCRATCHPAD_L1: u32 = 16_384;
const SCRATCHPAD_L2: u32 = 262_144;
const SCRATCHPAD_L3: u32 = 2_097_152;
const L1_MASK: u32 = (SCRATCHPAD_L1 / 8 - 1) * 8;
const L2_MASK: u32 = (SCRATCHPAD_L2 / 8 - 1) * 8;
const L3_MASK: u32 = (SCRATCHPAD_L3 / 8 - 1) * 8;
/// Mask of a 64-byte-aligned scratchpad address (`ScratchpadL3Mask64`).
pub const L3_MASK64: u32 = (SCRATCHPAD_L3 / 64 - 1) * 64;
/// Mask of a dataset address (`CacheLineAlignMask`).
pub const CACHE_LINE_ALIGN_MASK: u32 = (2_147_483_648u64 - 1) as u32 & !63;
/// Dataset items past the base size (`DatasetExtraItems`).
pub(crate) const DATASET_EXTRA_ITEMS: u64 = 33_554_368 / 64;
const JUMP_BITS: u32 = 8;
const JUMP_OFFSET: u32 = 8;
const STORE_L3_CONDITION: u8 = 14;
const REGISTER_NEEDS_DISPLACEMENT: usize = 5;
const MANTISSA_MASK: u64 = (1 << 52) - 1;
const DYNAMIC_MANTISSA_MASK: u64 = (1 << 56) - 1;
const FSCAL_MASK: u64 = 0x80F0_0000_0000_0000;

/// Instruction types, numbered as `InstructionType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Kind {
    IaddRs,
    IaddM,
    IsubR,
    IsubM,
    ImulR,
    ImulM,
    ImulhR,
    ImulhM,
    IsmulhR,
    IsmulhM,
    ImulRcp,
    InegR,
    IxorR,
    IxorM,
    IrorR,
    IrolR,
    IswapR,
    FswapR,
    FaddR,
    FaddM,
    FsubR,
    FsubM,
    FscalR,
    FmulR,
    FdivM,
    FsqrtR,
    Cbranch,
    Cfround,
    Istore,
    Nop,
}

/// Opcode frequencies out of 256 (`RANDOMX_FREQ_*`), in opcode order.
const FREQUENCIES: [(Kind, u16); 30] = [
    (Kind::IaddRs, 16),
    (Kind::IaddM, 7),
    (Kind::IsubR, 16),
    (Kind::IsubM, 7),
    (Kind::ImulR, 16),
    (Kind::ImulM, 4),
    (Kind::ImulhR, 4),
    (Kind::ImulhM, 1),
    (Kind::IsmulhR, 4),
    (Kind::IsmulhM, 1),
    (Kind::ImulRcp, 8),
    (Kind::InegR, 2),
    (Kind::IxorR, 15),
    (Kind::IxorM, 5),
    (Kind::IrorR, 8),
    (Kind::IrolR, 2),
    (Kind::IswapR, 4),
    (Kind::FswapR, 4),
    (Kind::FaddR, 16),
    (Kind::FaddM, 5),
    (Kind::FsubR, 16),
    (Kind::FsubM, 5),
    (Kind::FscalR, 6),
    (Kind::FmulR, 32),
    (Kind::FdivM, 4),
    (Kind::FsqrtR, 6),
    (Kind::Cbranch, 25),
    (Kind::Cfround, 1),
    (Kind::Istore, 16),
    (Kind::Nop, 0),
];

const fn opcode_table() -> [Kind; 256] {
    let mut t = [Kind::Nop; 256];
    let mut opcode = 0;
    let mut k = 0;
    while k < FREQUENCIES.len() {
        let mut n = 0;
        while n < FREQUENCIES[k].1 {
            t[opcode] = FREQUENCIES[k].0;
            opcode += 1;
            n += 1;
        }
        k += 1;
    }
    assert!(opcode == 256, "frequencies must sum to 256");
    t
}

/// The instruction type of each opcode.
pub const OPCODES: [Kind; 256] = opcode_table();

/// One VM instruction, as generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Instruction {
    /// Opcode, mapped to a type by [`OPCODES`].
    pub opcode: u8,
    /// Destination register (taken modulo the register count).
    pub dst: u8,
    /// Source register (taken modulo the register count).
    pub src: u8,
    /// Modifier: bits 0-1 memory level, 2-3 shift, 4-7 condition.
    pub modifier: u8,
    /// Immediate.
    pub imm32: u32,
}

impl Instruction {
    fn from_bytes(b: &[u8; 8]) -> Self {
        Self { opcode: b[0], dst: b[1], src: b[2], modifier: b[3], imm32: u32::from_le_bytes([b[4], b[5], b[6], b[7]]) }
    }
    fn mod_mem(&self) -> u8 {
        self.modifier % 4
    }
    fn mod_shift(&self) -> u32 {
        ((self.modifier >> 2) % 4) as u32
    }
    fn mod_cond(&self) -> u8 {
        self.modifier >> 4
    }
}

/// A generated program: its instructions and, for each `CBRANCH`, the
/// instruction it jumps back to (resolved at generation, as the reference's
/// bytecode compiler does).
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Program {
    /// The [`PROGRAM_SIZE`] instructions.
    pub instructions: Vec<Instruction>,
    /// For a `CBRANCH` at `i`, the index of the last earlier instruction that
    /// modified its register (or -1); execution resumes after it. Zero for
    /// other instructions.
    pub branch_targets: Vec<i16>,
}

/// The program configuration (`ProgramConfiguration` plus the dataset offset).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Config {
    /// `readReg0` to `readReg3`.
    pub read_reg: [u8; 4],
    /// Exponent masks of the E registers' low and high halves.
    pub e_mask: [u64; 2],
    /// Byte offset added to dataset addresses.
    pub dataset_offset: u64,
}

/// The register file, in the reference's `RegisterFile` order. Each float
/// register is a pair `[lo, hi]` of binary64 bit patterns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Registers {
    /// Integer registers r0 to r7.
    pub r: [u64; 8],
    /// Float group F.
    pub f: [[u64; 2]; 4],
    /// Float group E.
    pub e: [[u64; 2]; 4],
    /// Float group A (read-only during a program).
    pub a: [[u64; 2]; 4],
}

impl Registers {
    /// The 256-byte little-endian `RegisterFile` that Hash512 and Hash256 read.
    pub fn to_bytes(&self) -> [u8; 256] {
        let mut out = [0u8; 256];
        let words = self.r.iter().chain(self.f.iter().chain(&self.e).chain(&self.a).flatten());
        for (i, w) in words.enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// What generating a program sets up.
pub struct Generated {
    /// The program.
    pub program: Program,
    /// Its configuration.
    pub config: Config,
    /// The A registers.
    pub a: [[u64; 2]; 4],
    /// The initial `ma`.
    pub ma: u32,
    /// The initial `mx`.
    pub mx: u32,
}

fn small_positive_float_bits(entropy: u64) -> u64 {
    let exponent = ((entropy >> 59) + 1023) & 0x7FF;
    exponent << 52 | (entropy & MANTISSA_MASK)
}

fn float_mask(entropy: u64) -> u64 {
    let static_exponent = (0x300 | (entropy >> 60) << 4) << 52;
    (entropy & ((1 << 22) - 1)) | static_exponent
}

/// Generate a program from a 64-byte seed with `AesGenerator4R`, and set up
/// its configuration (`generateProgram` and `randomx_vm::initialize`).
pub fn generate(seed: &[u8; 64]) -> Generated {
    let mut bytes = [0u8; PROGRAM_BYTES];
    aes::fill_4r(&aes::state_from_bytes(seed), &mut bytes);
    let entropy: [u64; 16] =
        core::array::from_fn(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().expect("8")));
    let instructions: Vec<Instruction> = bytes[128..].as_chunks::<8>().0.iter().map(Instruction::from_bytes).collect();

    let a = core::array::from_fn(|i| {
        [small_positive_float_bits(entropy[2 * i]), small_positive_float_bits(entropy[2 * i + 1])]
    });
    let ma = (entropy[8] & CACHE_LINE_ALIGN_MASK as u64) as u32;
    let mx = entropy[10] as u32;
    let address_registers = entropy[12];
    let read_reg = core::array::from_fn(|i| (2 * i as u64 + ((address_registers >> i) & 1)) as u8);
    let dataset_offset = (entropy[13] % (DATASET_EXTRA_ITEMS + 1)) * LINE_SIZE as u64;
    let e_mask = [float_mask(entropy[14]), float_mask(entropy[15])];

    let branch_targets = branch_targets(&instructions);
    Generated {
        program: Program { instructions, branch_targets },
        config: Config { read_reg, e_mask, dataset_offset },
        a,
        ma,
        mx,
    }
}

/// Resolve each `CBRANCH`'s target: the last instruction before it that
/// modified its register (`registerUsage` in the bytecode compiler).
fn branch_targets(program: &[Instruction]) -> Vec<i16> {
    let mut usage = [-1i16; 8];
    let mut targets = Vec::with_capacity(program.len());
    for (i, instr) in program.iter().enumerate() {
        let i = i as i16;
        let dst = (instr.dst % 8) as usize;
        let src = (instr.src % 8) as usize;
        let mut target = 0;
        match OPCODES[instr.opcode as usize] {
            Kind::IaddRs
            | Kind::IaddM
            | Kind::IsubR
            | Kind::IsubM
            | Kind::ImulR
            | Kind::ImulM
            | Kind::ImulhR
            | Kind::ImulhM
            | Kind::IsmulhR
            | Kind::IsmulhM
            | Kind::InegR
            | Kind::IxorR
            | Kind::IxorM
            | Kind::IrorR
            | Kind::IrolR => usage[dst] = i,
            Kind::ImulRcp => {
                if !is_zero_or_power_of_2(instr.imm32 as u64) {
                    usage[dst] = i;
                }
            }
            Kind::IswapR => {
                if src != dst {
                    usage[dst] = i;
                    usage[src] = i;
                }
            }
            Kind::Cbranch => {
                target = usage[dst];
                usage = [i; 8];
            }
            _ => {}
        }
        targets.push(target);
    }
    targets
}

/// The VM state one instruction reads and writes, besides the scratchpad.
pub struct Machine<'a> {
    /// The registers.
    pub regs: &'a mut Registers,
    /// The rounding mode register.
    pub fprc: &'a mut u8,
    /// The program configuration.
    pub config: &'a Config,
}

fn read_word<M: Memory>(mem: &mut M, addr: u32) -> u64 {
    let line = mem.read(Region::Scratchpad, addr / LINE_SIZE as u32);
    word(&line, (addr as usize % LINE_SIZE) / 8)
}

fn write_word<M: Memory>(mem: &mut M, addr: u32, value: u64) {
    let index = addr / LINE_SIZE as u32;
    let mut line = mem.read(Region::Scratchpad, index);
    let at = addr as usize % LINE_SIZE;
    line[at..at + 8].copy_from_slice(&value.to_le_bytes());
    mem.write(Region::Scratchpad, index, &line);
}

/// Two signed 32-bit integers, as two doubles (`rx_cvt_packed_int_vec_f128`).
pub fn convert_pair(x: u64) -> [u64; 2] {
    [softfloat::from_i32(x as u32 as i32), softfloat::from_i32((x >> 32) as u32 as i32)]
}

/// Load the F and E registers from a scratchpad line (loop step 3).
pub fn load_float_registers(regs: &mut Registers, config: &Config, line: &[u8; 64]) {
    for i in 0..4 {
        regs.f[i] = convert_pair(word(line, i));
        regs.e[i] = mask_e(config, convert_pair(word(line, 4 + i)));
    }
}

/// `maskRegisterExponentMantissa`: force a value into the E group's range.
fn mask_e(config: &Config, x: [u64; 2]) -> [u64; 2] {
    [(x[0] & DYNAMIC_MANTISSA_MASK) | config.e_mask[0], (x[1] & DYNAMIC_MANTISSA_MASK) | config.e_mask[1]]
}

/// XOR the F registers with the E registers and return them as a line
/// (loop steps 11 and 12).
pub fn mix_float_registers(regs: &mut Registers) -> [u8; 64] {
    for (f, e) in regs.f.iter_mut().zip(regs.e) {
        f[0] ^= e[0];
        f[1] ^= e[1];
    }
    let w: [u64; 8] = core::array::from_fn(|i| regs.f[i / 2][i % 2]);
    from_words(&w)
}

impl Machine<'_> {
    fn rounding(&self) -> Rounding {
        Rounding::from_fprc(*self.fprc)
    }

    /// Execute instruction `ip` of `program`; returns the next `ip`
    /// ([`PROGRAM_SIZE`] at the end of the program).
    pub fn execute<M: Memory>(&mut self, program: &Program, ip: usize, mem: &mut M) -> usize {
        let instr = program.instructions[ip];
        let dst = (instr.dst % 8) as usize;
        let src = (instr.src % 8) as usize;
        let imm = sign_extend(instr.imm32);
        let mem_mask = if instr.mod_mem() != 0 { L1_MASK } else { L2_MASK };
        let rm = self.rounding();
        let r = &mut self.regs.r;
        // Integer loads: with src == dst the address is the immediate in L3.
        let int_addr = |r: &[u64; 8]| {
            if src != dst {
                (r[src].wrapping_add(imm) as u32) & mem_mask
            } else {
                (imm as u32) & L3_MASK
            }
        };
        let float_addr = |r: &[u64; 8]| (r[src].wrapping_add(imm) as u32) & mem_mask;
        match OPCODES[instr.opcode as usize] {
            Kind::IaddRs => {
                let displacement = if dst == REGISTER_NEEDS_DISPLACEMENT { imm } else { 0 };
                r[dst] = r[dst].wrapping_add((r[src] << instr.mod_shift()).wrapping_add(displacement));
            }
            Kind::IaddM => r[dst] = r[dst].wrapping_add(read_word(mem, int_addr(r))),
            Kind::IsubR => r[dst] = r[dst].wrapping_sub(if src != dst { r[src] } else { imm }),
            Kind::IsubM => r[dst] = r[dst].wrapping_sub(read_word(mem, int_addr(r))),
            Kind::ImulR => r[dst] = r[dst].wrapping_mul(if src != dst { r[src] } else { imm }),
            Kind::ImulM => r[dst] = r[dst].wrapping_mul(read_word(mem, int_addr(r))),
            Kind::ImulhR => r[dst] = mulh(r[dst], r[src]),
            Kind::ImulhM => r[dst] = mulh(r[dst], read_word(mem, int_addr(r))),
            Kind::IsmulhR => r[dst] = smulh(r[dst], r[src]),
            Kind::IsmulhM => r[dst] = smulh(r[dst], read_word(mem, int_addr(r))),
            Kind::ImulRcp => {
                if !is_zero_or_power_of_2(instr.imm32 as u64) {
                    r[dst] = r[dst].wrapping_mul(reciprocal(instr.imm32));
                }
            }
            Kind::InegR => r[dst] = r[dst].wrapping_neg(),
            Kind::IxorR => r[dst] ^= if src != dst { r[src] } else { imm },
            Kind::IxorM => r[dst] ^= read_word(mem, int_addr(r)),
            Kind::IrorR => {
                r[dst] = r[dst].rotate_right((if src != dst { r[src] } else { instr.imm32 as u64 } & 63) as u32)
            }
            Kind::IrolR => {
                r[dst] = r[dst].rotate_left((if src != dst { r[src] } else { instr.imm32 as u64 } & 63) as u32)
            }
            Kind::IswapR => r.swap(dst, src),
            Kind::FswapR => {
                let d = (instr.dst % 8) as usize;
                let reg = if d < 4 { &mut self.regs.f[d] } else { &mut self.regs.e[d - 4] };
                reg.swap(0, 1);
            }
            Kind::FaddR => {
                let (d, s) = ((instr.dst % 4) as usize, (instr.src % 4) as usize);
                let a = self.regs.a[s];
                let f = &mut self.regs.f[d];
                *f = [softfloat::add(f[0], a[0], rm), softfloat::add(f[1], a[1], rm)];
            }
            Kind::FaddM => {
                let x = convert_pair(read_word(mem, float_addr(r)));
                let f = &mut self.regs.f[(instr.dst % 4) as usize];
                *f = [softfloat::add(f[0], x[0], rm), softfloat::add(f[1], x[1], rm)];
            }
            Kind::FsubR => {
                let (d, s) = ((instr.dst % 4) as usize, (instr.src % 4) as usize);
                let a = self.regs.a[s];
                let f = &mut self.regs.f[d];
                *f = [softfloat::sub(f[0], a[0], rm), softfloat::sub(f[1], a[1], rm)];
            }
            Kind::FsubM => {
                let x = convert_pair(read_word(mem, float_addr(r)));
                let f = &mut self.regs.f[(instr.dst % 4) as usize];
                *f = [softfloat::sub(f[0], x[0], rm), softfloat::sub(f[1], x[1], rm)];
            }
            Kind::FscalR => {
                let f = &mut self.regs.f[(instr.dst % 4) as usize];
                *f = [f[0] ^ FSCAL_MASK, f[1] ^ FSCAL_MASK];
            }
            Kind::FmulR => {
                let (d, s) = ((instr.dst % 4) as usize, (instr.src % 4) as usize);
                let a = self.regs.a[s];
                let e = &mut self.regs.e[d];
                *e = [softfloat::mul(e[0], a[0], rm), softfloat::mul(e[1], a[1], rm)];
            }
            Kind::FdivM => {
                let x = mask_e(self.config, convert_pair(read_word(mem, float_addr(r))));
                let e = &mut self.regs.e[(instr.dst % 4) as usize];
                *e = [softfloat::div(e[0], x[0], rm), softfloat::div(e[1], x[1], rm)];
            }
            Kind::FsqrtR => {
                let e = &mut self.regs.e[(instr.dst % 4) as usize];
                *e = [softfloat::sqrt(e[0], rm), softfloat::sqrt(e[1], rm)];
            }
            Kind::Cbranch => {
                let shift = instr.mod_cond() as u32 + JUMP_OFFSET;
                // Set the condition's lowest bit and clear the one below it,
                // which limits successive jumps.
                let c = (imm | 1 << shift) & !(1 << (shift - 1));
                let mask = ((1u64 << JUMP_BITS) - 1) << shift;
                r[dst] = r[dst].wrapping_add(c);
                if r[dst] & mask == 0 {
                    return (program.branch_targets[ip] + 1) as usize;
                }
            }
            Kind::Cfround => *self.fprc = (r[src].rotate_right(instr.imm32 & 63) % 4) as u8,
            Kind::Istore => {
                let mask = if instr.mod_cond() < STORE_L3_CONDITION { mem_mask } else { L3_MASK };
                let addr = (r[dst].wrapping_add(imm) as u32) & mask;
                let value = r[src];
                write_word(mem, addr, value);
            }
            Kind::Nop => {}
        }
        ip + 1
    }
}
