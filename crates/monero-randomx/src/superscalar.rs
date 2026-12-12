//! SuperscalarHash: program generation and execution (`superscalar.cpp`).
//!
//! The generator simulates how an Intel Ivy Bridge core would decode and
//! schedule each instruction, so the program depends on that simulation bit
//! for bit. This is a line-by-line port of the reference; names follow it.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};

use crate::blake2b::Blake2Generator;

/// Target latency, in cycles of the reference CPU (`RANDOMX_SUPERSCALAR_LATENCY`).
pub const SUPERSCALAR_LATENCY: i32 = 170;
/// The most instructions a program can have (`SuperscalarMaxSize`).
pub const SUPERSCALAR_MAX_SIZE: usize = 3 * SUPERSCALAR_LATENCY as usize + 2;

/// Instruction types, numbered as `SuperscalarInstructionType`.
pub mod op {
    /// `r[dst] -= r[src]`
    pub const ISUB_R: u8 = 0;
    /// `r[dst] ^= r[src]`
    pub const IXOR_R: u8 = 1;
    /// `r[dst] += r[src] << shift`
    pub const IADD_RS: u8 = 2;
    /// `r[dst] *= r[src]`
    pub const IMUL_R: u8 = 3;
    /// `r[dst] = r[dst] >>> imm32`
    pub const IROR_C: u8 = 4;
    /// `r[dst] += sign_extend(imm32)`
    pub const IADD_C7: u8 = 5;
    /// `r[dst] ^= sign_extend(imm32)`
    pub const IXOR_C7: u8 = 6;
    /// As [`IADD_C7`].
    pub const IADD_C8: u8 = 7;
    /// As [`IXOR_C7`].
    pub const IXOR_C8: u8 = 8;
    /// As [`IADD_C7`].
    pub const IADD_C9: u8 = 9;
    /// As [`IXOR_C7`].
    pub const IXOR_C9: u8 = 10;
    /// `r[dst] = mulhi(r[dst], r[src])`, unsigned
    pub const IMULH_R: u8 = 11;
    /// `r[dst] = mulhi(r[dst], r[src])`, signed
    pub const ISMULH_R: u8 = 12;
    /// `r[dst] *= 2^x / imm32`
    pub const IMUL_RCP: u8 = 13;
}

const INVALID: i32 = -1;

/// One SuperscalarHash instruction, in the reference's 8-byte layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Instruction {
    /// One of the [`op`] constants.
    pub opcode: u8,
    /// Destination register.
    pub dst: u8,
    /// Source register (equal to `dst` where there is none).
    pub src: u8,
    /// Modifier: bits 2-3 are `IADD_RS`'s shift.
    pub modifier: u8,
    /// Immediate.
    pub imm32: u32,
}

impl Instruction {
    /// The reference's in-memory encoding.
    pub fn to_bytes(&self) -> [u8; 8] {
        let i = self.imm32.to_le_bytes();
        [self.opcode, self.dst, self.src, self.modifier, i[0], i[1], i[2], i[3]]
    }
}

/// A generated SuperscalarHash program.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Program {
    /// The instructions, at most [`SUPERSCALAR_MAX_SIZE`].
    pub instructions: Vec<Instruction>,
    /// The register whose value picks the next cache line.
    pub address_register: u8,
    /// `reciprocal(imm32)` of each `IMUL_RCP`, in program order (the
    /// reference's `reciprocalCache`), so that execution does no division.
    pub reciprocals: Vec<u64>,
}

impl Program {
    /// The program's instructions in the reference's encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.instructions.iter().flat_map(|i| i.to_bytes()).collect()
    }
}

/// `randomx_reciprocal`: `2^x / divisor` for the highest `x` with a result
/// below `2^64`. `divisor` must not be 0 or a power of two.
pub fn reciprocal(divisor: u32) -> u64 {
    debug_assert!(!is_zero_or_power_of_2(divisor as u64));
    let p2exp63 = 1u64 << 63;
    let d = divisor as u64;
    let q = p2exp63 / d;
    let r = p2exp63 % d;
    let shift = 64 - d.leading_zeros();
    (q << shift) + ((r << shift) / d)
}

/// `isZeroOrPowerOf2`.
pub const fn is_zero_or_power_of_2(x: u64) -> bool {
    x & x.wrapping_sub(1) == 0
}

/// Sign-extend a 32-bit immediate to 64 bits.
pub const fn sign_extend(x: u32) -> u64 {
    x as i32 as i64 as u64
}

/// High 64 bits of the unsigned 128-bit product.
pub const fn mulh(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) >> 64) as u64
}

/// High 64 bits of the signed 128-bit product.
pub const fn smulh(a: u64, b: u64) -> u64 {
    ((a as i64 as i128 * b as i64 as i128) >> 64) as u64
}

/// Run `prog` on the registers (`executeSuperscalar`).
pub fn execute(r: &mut [u64; 8], prog: &Program) {
    let mut rcp = prog.reciprocals.iter();
    for i in &prog.instructions {
        let (d, s) = (i.dst as usize, i.src as usize);
        match i.opcode {
            op::ISUB_R => r[d] = r[d].wrapping_sub(r[s]),
            op::IXOR_R => r[d] ^= r[s],
            op::IADD_RS => r[d] = r[d].wrapping_add(r[s] << ((i.modifier >> 2) % 4)),
            op::IMUL_R => r[d] = r[d].wrapping_mul(r[s]),
            op::IROR_C => r[d] = r[d].rotate_right(i.imm32),
            op::IADD_C7 | op::IADD_C8 | op::IADD_C9 => r[d] = r[d].wrapping_add(sign_extend(i.imm32)),
            op::IXOR_C7 | op::IXOR_C8 | op::IXOR_C9 => r[d] ^= sign_extend(i.imm32),
            op::IMULH_R => r[d] = mulh(r[d], r[s]),
            op::ISMULH_R => r[d] = smulh(r[d], r[s]),
            op::IMUL_RCP => r[d] = r[d].wrapping_mul(*rcp.next().expect("one reciprocal per IMUL_RCP")),
            _ => unreachable!("superscalar opcode {}", i.opcode),
        }
    }
}

// --- The generator --------------------------------------------------------

/// Execution ports a micro-op can go to.
mod port {
    pub const NULL: u8 = 0;
    pub const P0: u8 = 1;
    pub const P1: u8 = 2;
    pub const P5: u8 = 4;
    pub const P01: u8 = P0 | P1;
    pub const P05: u8 = P0 | P5;
    pub const P015: u8 = P0 | P1 | P5;
}

/// A macro-op as the x86 decoder emits it: one or two micro-ops.
#[derive(Clone, Copy)]
struct MacroOp {
    latency: i32,
    uop1: u8,
    uop2: u8,
    dependent: bool,
}

impl MacroOp {
    const fn new(latency: i32, uop1: u8, uop2: u8) -> Self {
        Self { latency, uop1, uop2, dependent: false }
    }
    const fn is_simple(&self) -> bool {
        self.uop2 == port::NULL
    }
    const fn is_eliminated(&self) -> bool {
        self.uop1 == port::NULL
    }
}

const SUB_RR: MacroOp = MacroOp::new(1, port::P015, port::NULL);
const XOR_RR: MacroOp = MacroOp::new(1, port::P015, port::NULL);
const IMUL_R: MacroOp = MacroOp::new(4, port::P1, port::P5);
const MUL_R: MacroOp = MacroOp::new(4, port::P1, port::P5);
const MOV_RR: MacroOp = MacroOp::new(0, port::NULL, port::NULL);
const LEA_SIB: MacroOp = MacroOp::new(1, port::P01, port::NULL);
const IMUL_RR: MacroOp = MacroOp::new(3, port::P1, port::NULL);
const ROR_RI: MacroOp = MacroOp::new(1, port::P05, port::NULL);
const ADD_RI: MacroOp = MacroOp::new(1, port::P015, port::NULL);
const XOR_RI: MacroOp = MacroOp::new(1, port::P015, port::NULL);
const MOV_RI64: MacroOp = MacroOp::new(1, port::P015, port::NULL);
const IMUL_RR_DEP: MacroOp = MacroOp { dependent: true, ..IMUL_RR };

/// `SuperscalarInstructionInfo`.
struct Info {
    ty: i32,
    ops: &'static [MacroOp],
    result_op: i32,
    dst_op: i32,
    src_op: i32,
}

const fn info(ty: u8, ops: &'static [MacroOp], src_op: i32) -> Info {
    Info { ty: ty as i32, ops, result_op: 0, dst_op: 0, src_op }
}

const I_ISUB_R: Info = info(op::ISUB_R, &[SUB_RR], 0);
const I_IXOR_R: Info = info(op::IXOR_R, &[XOR_RR], 0);
const I_IADD_RS: Info = info(op::IADD_RS, &[LEA_SIB], 0);
const I_IMUL_R: Info = info(op::IMUL_R, &[IMUL_RR], 0);
const I_IROR_C: Info = info(op::IROR_C, &[ROR_RI], -1);
const I_IADD_C7: Info = info(op::IADD_C7, &[ADD_RI], -1);
const I_IXOR_C7: Info = info(op::IXOR_C7, &[XOR_RI], -1);
const I_IADD_C8: Info = info(op::IADD_C8, &[ADD_RI], -1);
const I_IXOR_C8: Info = info(op::IXOR_C8, &[XOR_RI], -1);
const I_IADD_C9: Info = info(op::IADD_C9, &[ADD_RI], -1);
const I_IXOR_C9: Info = info(op::IXOR_C9, &[XOR_RI], -1);
const I_IMULH_R: Info =
    Info { ty: op::IMULH_R as i32, ops: &[MOV_RR, MUL_R, MOV_RR], result_op: 1, dst_op: 0, src_op: 1 };
const I_ISMULH_R: Info =
    Info { ty: op::ISMULH_R as i32, ops: &[MOV_RR, IMUL_R, MOV_RR], result_op: 1, dst_op: 0, src_op: 1 };
const I_IMUL_RCP: Info =
    Info { ty: op::IMUL_RCP as i32, ops: &[MOV_RI64, IMUL_RR_DEP], result_op: 1, dst_op: 1, src_op: -1 };
const I_NOP: Info = Info { ty: INVALID, ops: &[], result_op: 0, dst_op: 0, src_op: 0 };

/// `DecoderBuffer`: one way to split a 16-byte fetch window into
/// instruction slots of the given sizes.
struct DecoderBuffer {
    index: i32,
    counts: &'static [i32],
}

const BUFFER_484: DecoderBuffer = DecoderBuffer { index: 0, counts: &[4, 8, 4] };
const BUFFER_7333: DecoderBuffer = DecoderBuffer { index: 1, counts: &[7, 3, 3, 3] };
const BUFFER_3733: DecoderBuffer = DecoderBuffer { index: 2, counts: &[3, 7, 3, 3] };
const BUFFER_493: DecoderBuffer = DecoderBuffer { index: 3, counts: &[4, 9, 3] };
const BUFFER_4444: DecoderBuffer = DecoderBuffer { index: 4, counts: &[4, 4, 4, 4] };
const BUFFER_3310: DecoderBuffer = DecoderBuffer { index: 5, counts: &[3, 3, 10] };
const BUFFERS: [&DecoderBuffer; 4] = [&BUFFER_484, &BUFFER_7333, &BUFFER_3733, &BUFFER_493];

fn fetch_next(ty: i32, cycle: i32, mul_count: i32, gen: &mut Blake2Generator) -> &'static DecoderBuffer {
    // A full 128-bit multiplication is followed by 3-3-10.
    if ty == op::IMULH_R as i32 || ty == op::ISMULH_R as i32 {
        return &BUFFER_3310;
    }
    // Keep the multiplication port saturated.
    if mul_count < cycle + 1 {
        return &BUFFER_4444;
    }
    // IMUL_RCP's multiplication needs a 4-byte slot next.
    if ty == op::IMUL_RCP as i32 {
        return if gen.get_byte() & 1 != 0 { &BUFFER_484 } else { &BUFFER_493 };
    }
    BUFFERS[(gen.get_byte() & 3) as usize]
}

/// `RegisterInfo`.
#[derive(Clone, Copy)]
struct RegisterInfo {
    latency: i32,
    last_op_group: i32,
    last_op_par: i32,
}

const REGISTER_NEEDS_DISPLACEMENT: i32 = 5;

fn select_register(available: &[i32], gen: &mut Blake2Generator) -> Option<i32> {
    match available.len() {
        0 => None,
        1 => Some(available[0]),
        n => Some(available[(gen.get_u32() % n as u32) as usize]),
    }
}

/// `SuperscalarInstruction`: the instruction being placed.
struct Candidate {
    info: &'static Info,
    src: i32,
    dst: i32,
    modifier: u8,
    imm32: u32,
    op_group: i32,
    op_group_par: i32,
    can_reuse: bool,
    group_par_is_source: bool,
}

impl Candidate {
    const fn null() -> Self {
        Self {
            info: &I_NOP,
            src: -1,
            dst: -1,
            modifier: 0,
            imm32: 0,
            op_group: INVALID,
            op_group_par: 0,
            can_reuse: false,
            group_par_is_source: false,
        }
    }

    fn to_instr(&self) -> Instruction {
        Instruction {
            opcode: self.info.ty as u8,
            dst: self.dst as u8,
            src: if self.src >= 0 { self.src as u8 } else { self.dst as u8 },
            modifier: self.modifier,
            imm32: self.imm32,
        }
    }

    fn create_for_slot(&mut self, gen: &mut Blake2Generator, slot_size: i32, fetch_type: i32, is_last: bool) {
        let info = match slot_size {
            3 if is_last => [&I_ISUB_R, &I_IXOR_R, &I_IMULH_R, &I_ISMULH_R][(gen.get_byte() & 3) as usize],
            3 => [&I_ISUB_R, &I_IXOR_R][(gen.get_byte() & 1) as usize],
            4 if fetch_type == 4 && !is_last => &I_IMUL_R,
            4 => [&I_IROR_C, &I_IADD_RS][(gen.get_byte() & 1) as usize],
            7 => [&I_IXOR_C7, &I_IADD_C7][(gen.get_byte() & 1) as usize],
            8 => [&I_IXOR_C8, &I_IADD_C8][(gen.get_byte() & 1) as usize],
            9 => [&I_IXOR_C9, &I_IADD_C9][(gen.get_byte() & 1) as usize],
            10 => &I_IMUL_RCP,
            _ => unreachable!("slot size {slot_size}"),
        };
        self.create(info, gen);
    }

    fn create(&mut self, info: &'static Info, gen: &mut Blake2Generator) {
        self.info = info;
        self.src = -1;
        self.dst = -1;
        self.can_reuse = false;
        self.group_par_is_source = false;
        match info.ty as u8 {
            op::ISUB_R => {
                self.modifier = 0;
                self.imm32 = 0;
                self.op_group = op::IADD_RS as i32;
                self.group_par_is_source = true;
            }
            op::IXOR_R => {
                self.modifier = 0;
                self.imm32 = 0;
                self.op_group = op::IXOR_R as i32;
                self.group_par_is_source = true;
            }
            op::IADD_RS => {
                self.modifier = gen.get_byte();
                self.imm32 = 0;
                self.op_group = op::IADD_RS as i32;
                self.group_par_is_source = true;
            }
            op::IMUL_R => {
                self.modifier = 0;
                self.imm32 = 0;
                self.op_group = op::IMUL_R as i32;
                self.group_par_is_source = true;
            }
            op::IROR_C => {
                self.modifier = 0;
                loop {
                    self.imm32 = (gen.get_byte() & 63) as u32;
                    if self.imm32 != 0 {
                        break;
                    }
                }
                self.op_group = op::IROR_C as i32;
                self.op_group_par = -1;
            }
            op::IADD_C7 | op::IADD_C8 | op::IADD_C9 => {
                self.modifier = 0;
                self.imm32 = gen.get_u32();
                self.op_group = op::IADD_C7 as i32;
                self.op_group_par = -1;
            }
            op::IXOR_C7 | op::IXOR_C8 | op::IXOR_C9 => {
                self.modifier = 0;
                self.imm32 = gen.get_u32();
                self.op_group = op::IXOR_C7 as i32;
                self.op_group_par = -1;
            }
            op::IMULH_R | op::ISMULH_R => {
                self.can_reuse = true;
                self.modifier = 0;
                self.imm32 = 0;
                self.op_group = info.ty;
                self.op_group_par = gen.get_u32() as i32;
            }
            op::IMUL_RCP => {
                self.modifier = 0;
                loop {
                    self.imm32 = gen.get_u32();
                    if !is_zero_or_power_of_2(self.imm32 as u64) {
                        break;
                    }
                }
                self.op_group = op::IMUL_RCP as i32;
                self.op_group_par = -1;
            }
            _ => {}
        }
    }

    fn select_destination(
        &mut self,
        cycle: i32,
        allow_chained_mul: bool,
        registers: &[RegisterInfo; 8],
        gen: &mut Blake2Generator,
    ) -> bool {
        let mut available = [0i32; 8];
        let mut n = 0;
        for (i, reg) in registers.iter().enumerate() {
            let i = i as i32;
            if reg.latency <= cycle
                && (self.can_reuse || i != self.src)
                && (allow_chained_mul || self.op_group != op::IMUL_R as i32 || reg.last_op_group != op::IMUL_R as i32)
                && (reg.last_op_group != self.op_group || reg.last_op_par != self.op_group_par)
                && (self.info.ty != op::IADD_RS as i32 || i != REGISTER_NEEDS_DISPLACEMENT)
            {
                available[n] = i;
                n += 1;
            }
        }
        match select_register(&available[..n], gen) {
            Some(r) => {
                self.dst = r;
                true
            }
            None => false,
        }
    }

    fn select_source(&mut self, cycle: i32, registers: &[RegisterInfo; 8], gen: &mut Blake2Generator) -> bool {
        let mut available = [0i32; 8];
        let mut n = 0;
        for (i, reg) in registers.iter().enumerate() {
            if reg.latency <= cycle {
                available[n] = i as i32;
                n += 1;
            }
        }
        // With only two candidates for IADD_RS, one of them r5, r5 must be the
        // source because it cannot be the destination.
        if n == 2
            && self.info.ty == op::IADD_RS as i32
            && (available[0] == REGISTER_NEEDS_DISPLACEMENT || available[1] == REGISTER_NEEDS_DISPLACEMENT)
        {
            self.src = REGISTER_NEEDS_DISPLACEMENT;
            self.op_group_par = REGISTER_NEEDS_DISPLACEMENT;
            return true;
        }
        match select_register(&available[..n], gen) {
            Some(r) => {
                self.src = r;
                if self.group_par_is_source {
                    self.op_group_par = r;
                }
                true
            }
            None => false,
        }
    }
}

const CYCLE_MAP_SIZE: i32 = SUPERSCALAR_LATENCY + 4;
const LOOK_FORWARD_CYCLES: i32 = 4;
const MAX_THROWAWAY_COUNT: i32 = 256;

type PortBusy = [[u8; 3]; CYCLE_MAP_SIZE as usize];

/// The first cycle from `cycle` where `uop` finds a free port, checking P5,
/// then P0, then P1; with `commit`, occupy it.
fn schedule_uop(commit: bool, uop: u8, busy: &mut PortBusy, mut cycle: i32) -> i32 {
    while cycle < CYCLE_MAP_SIZE {
        let c = &mut busy[cycle as usize];
        for (bit, slot) in [(port::P5, 2), (port::P0, 0), (port::P1, 1)] {
            if uop & bit != 0 && c[slot] == 0 {
                if commit {
                    c[slot] = uop;
                }
                return cycle;
            }
        }
        cycle += 1;
    }
    -1
}

fn schedule_mop(commit: bool, mop: &MacroOp, busy: &mut PortBusy, mut cycle: i32, dep_cycle: i32) -> i32 {
    if mop.dependent {
        cycle = cycle.max(dep_cycle);
    }
    if mop.is_eliminated() {
        return cycle;
    }
    if mop.is_simple() {
        return schedule_uop(commit, mop.uop1, busy, cycle);
    }
    // Both micro-ops in the same cycle.
    while cycle < CYCLE_MAP_SIZE {
        let c1 = schedule_uop(false, mop.uop1, busy, cycle);
        let c2 = schedule_uop(false, mop.uop2, busy, cycle);
        if c1 >= 0 && c1 == c2 {
            if commit {
                schedule_uop(true, mop.uop1, busy, c1);
                schedule_uop(true, mop.uop2, busy, c2);
            }
            return c1;
        }
        cycle += 1;
    }
    -1
}

const fn is_multiplication(ty: i32) -> bool {
    ty == op::IMUL_R as i32 || ty == op::IMULH_R as i32 || ty == op::ISMULH_R as i32 || ty == op::IMUL_RCP as i32
}

/// Generate one program from `gen` (`generateSuperscalar`).
pub fn generate(gen: &mut Blake2Generator) -> Program {
    let mut busy: PortBusy = [[0; 3]; CYCLE_MAP_SIZE as usize];
    let mut registers = [RegisterInfo { latency: 0, last_op_group: INVALID, last_op_par: -1 }; 8];
    let mut program: Vec<Instruction> = Vec::with_capacity(SUPERSCALAR_MAX_SIZE);

    let mut current = Candidate::null();
    let mut macro_op_index: usize = 0;
    let mut cycle: i32 = 0;
    let mut dep_cycle: i32 = 0;
    let mut ports_saturated = false;
    let mut mul_count: i32 = 0;
    let mut throw_away_count: i32 = 0;

    // Decode 16 bytes per cycle until a port saturates (in practice), the
    // latency target is reached, or the program is full.
    let mut decode_cycle = 0;
    while decode_cycle < SUPERSCALAR_LATENCY && !ports_saturated && program.len() < SUPERSCALAR_MAX_SIZE {
        let buffer = fetch_next(current.info.ty, decode_cycle, mul_count, gen);
        let mut buffer_index = 0;
        while buffer_index < buffer.counts.len() {
            let top_cycle = cycle;
            if macro_op_index >= current.info.ops.len() {
                if ports_saturated || program.len() >= SUPERSCALAR_MAX_SIZE {
                    break;
                }
                // An instruction whose first macro-op fits the slot.
                current.create_for_slot(
                    gen,
                    buffer.counts[buffer_index],
                    buffer.index,
                    buffer.counts.len() == buffer_index + 1,
                );
                macro_op_index = 0;
            }
            let mop = current.info.ops[macro_op_index];

            // The earliest cycle all of the macro-op's micro-ops can execute.
            let mut schedule_cycle = schedule_mop(false, &mop, &mut busy, cycle, dep_cycle);
            if schedule_cycle < 0 {
                ports_saturated = true;
                break;
            }

            // A source register ready by then, looking up to 4 cycles ahead.
            if macro_op_index as i32 == current.info.src_op {
                let mut forward = 0;
                while forward < LOOK_FORWARD_CYCLES && !current.select_source(schedule_cycle, &registers, gen) {
                    schedule_cycle += 1;
                    cycle += 1;
                    forward += 1;
                }
                if forward == LOOK_FORWARD_CYCLES {
                    if throw_away_count < MAX_THROWAWAY_COUNT {
                        throw_away_count += 1;
                        macro_op_index = current.info.ops.len();
                        continue;
                    }
                    current = Candidate::null();
                    break;
                }
            }
            // Likewise a destination register.
            if macro_op_index as i32 == current.info.dst_op {
                let mut forward = 0;
                while forward < LOOK_FORWARD_CYCLES
                    && !current.select_destination(schedule_cycle, throw_away_count > 0, &registers, gen)
                {
                    schedule_cycle += 1;
                    cycle += 1;
                    forward += 1;
                }
                if forward == LOOK_FORWARD_CYCLES {
                    if throw_away_count < MAX_THROWAWAY_COUNT {
                        throw_away_count += 1;
                        macro_op_index = current.info.ops.len();
                        continue;
                    }
                    current = Candidate::null();
                    break;
                }
            }
            throw_away_count = 0;

            // Schedule for real, now that the operands are known.
            schedule_cycle = schedule_mop(true, &mop, &mut busy, schedule_cycle, schedule_cycle);
            if schedule_cycle < 0 {
                ports_saturated = true;
                break;
            }
            dep_cycle = schedule_cycle + mop.latency;

            if macro_op_index as i32 == current.info.result_op {
                let ri = &mut registers[current.dst as usize];
                ri.latency = dep_cycle;
                ri.last_op_group = current.op_group;
                ri.last_op_par = current.op_group_par;
            }
            buffer_index += 1;
            macro_op_index += 1;

            if schedule_cycle >= SUPERSCALAR_LATENCY {
                ports_saturated = true;
            }
            cycle = top_cycle;

            if macro_op_index >= current.info.ops.len() {
                program.push(current.to_instr());
                mul_count += is_multiplication(current.info.ty) as i32;
            }
        }
        cycle += 1;
        decode_cycle += 1;
    }

    // The address register is the one with the longest dependency chain,
    // assuming one cycle per operation and unlimited parallelism.
    let mut asic_latencies = [0i32; 8];
    for i in &program {
        let lat_dst = asic_latencies[i.dst as usize] + 1;
        let lat_src = if i.dst != i.src { asic_latencies[i.src as usize] + 1 } else { 0 };
        asic_latencies[i.dst as usize] = lat_dst.max(lat_src);
    }
    let mut max = 0;
    let mut address_register = 0;
    for (i, &l) in asic_latencies.iter().enumerate() {
        if l > max {
            max = l;
            address_register = i as u8;
        }
    }

    let reciprocals = program.iter().filter(|i| i.opcode == op::IMUL_RCP).map(|i| reciprocal(i.imm32)).collect();
    Program { instructions: program, address_register, reciprocals }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reciprocal_vectors() {
        // RandomX tests.cpp, "randomx_reciprocal".
        assert_eq!(reciprocal(3), 12297829382473034410);
        assert_eq!(reciprocal(13), 11351842506898185609);
        assert_eq!(reciprocal(33), 17887751829051686415);
        assert_eq!(reciprocal(65537), 18446462603027742720);
        assert_eq!(reciprocal(15000001), 10316166306300415204);
        assert_eq!(reciprocal(3845182035), 10302264209224146340);
        assert_eq!(reciprocal(0xffffffff), 9223372039002259456);
    }

    #[test]
    fn generator_vectors() {
        // RandomX tests.cpp, "SuperscalarHash generator": Blake2b-256 of each
        // of the first ten programs for "test key 000".
        const REFERENCES: [&str; 10] = [
            "d3a4a6623738756f77e6104469102f082eff2a3e60be7ad696285ef7dfc72a61",
            "f5e7e0bbc7e93c609003d6359208688070afb4a77165a552ff7be63b38dfbc86",
            "85ed8b11734de5b3e9836641413a8f36e99e89694f419c8cd25c3f3f16c40c5a",
            "5dd956292cf5d5704ad99e362d70098b2777b2a1730520be52f772ca48cd3bc0",
            "6f14018ca7d519e9b48d91af094c0f2d7e12e93af0228782671a8640092af9e5",
            "134be097c92e2c45a92f23208cacd89e4ce51f1009a0b900dbe83b38de11d791",
            "268f9392c20c6e31371a5131f82bd7713d3910075f2f0468baafaa1abd2f3187",
            "c668a05fd909714ed4a91e8d96d67b17e44329e88bc71e0672b529a3fc16be47",
            "99739351315840963011e4c5d8e90ad0bfed3facdcb713fe8f7138fbf01c4c94",
            "14ab53d61880471f66e80183968d97effd5492b406876060e595fcf9682f9295",
        ];
        let mut gen = Blake2Generator::new(b"test key 000", 0);
        for want in REFERENCES {
            let prog = generate(&mut gen);
            let got = crate::blake2b::hash256(&prog.to_bytes());
            let got: alloc::string::String = got.iter().map(|b| alloc::format!("{b:02x}")).collect();
            assert_eq!(got, want);
        }
    }
}
