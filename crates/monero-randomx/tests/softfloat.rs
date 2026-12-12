//! The software floats against the host's SSE2 unit, in every rounding mode.

#![cfg(target_arch = "x86_64")]

use core::arch::asm;

use monero_randomx::softfloat::{self, Rounding};
use rand::{rngs::StdRng, Rng, SeedableRng};

#[derive(Clone, Copy, Debug)]
enum Op {
    Add,
    Sub,
    Mul,
    Div,
    Sqrt,
}

const MODES: [Rounding; 4] = [Rounding::Nearest, Rounding::Down, Rounding::Up, Rounding::Zero];

/// The host's result, with MXCSR's rounding field set to `fprc` and
/// flush-to-zero and denormals-are-zero off (all exceptions masked).
fn host(op: Op, a: u64, b: u64, fprc: u32) -> u64 {
    let mxcsr: u32 = 0x1F80 | (fprc << 13);
    let mut saved: u32 = 0;
    let mut x = f64::from_bits(a);
    let y = f64::from_bits(b);
    // SAFETY: only MXCSR and the named registers are touched, and MXCSR is
    // restored before the block ends.
    unsafe {
        match op {
            Op::Add => asm!("stmxcsr [{s}]", "ldmxcsr [{m}]", "addsd {x}, {y}", "ldmxcsr [{s}]",
                s = in(reg) &mut saved, m = in(reg) &mxcsr, x = inout(xmm_reg) x, y = in(xmm_reg) y),
            Op::Sub => asm!("stmxcsr [{s}]", "ldmxcsr [{m}]", "subsd {x}, {y}", "ldmxcsr [{s}]",
                s = in(reg) &mut saved, m = in(reg) &mxcsr, x = inout(xmm_reg) x, y = in(xmm_reg) y),
            Op::Mul => asm!("stmxcsr [{s}]", "ldmxcsr [{m}]", "mulsd {x}, {y}", "ldmxcsr [{s}]",
                s = in(reg) &mut saved, m = in(reg) &mxcsr, x = inout(xmm_reg) x, y = in(xmm_reg) y),
            Op::Div => asm!("stmxcsr [{s}]", "ldmxcsr [{m}]", "divsd {x}, {y}", "ldmxcsr [{s}]",
                s = in(reg) &mut saved, m = in(reg) &mxcsr, x = inout(xmm_reg) x, y = in(xmm_reg) y),
            Op::Sqrt => asm!("stmxcsr [{s}]", "ldmxcsr [{m}]", "sqrtsd {x}, {x}", "ldmxcsr [{s}]",
                s = in(reg) &mut saved, m = in(reg) &mxcsr, x = inout(xmm_reg) x),
        }
    }
    x.to_bits()
}

fn soft(op: Op, a: u64, b: u64, rm: Rounding) -> u64 {
    match op {
        Op::Add => softfloat::add(a, b, rm),
        Op::Sub => softfloat::sub(a, b, rm),
        Op::Mul => softfloat::mul(a, b, rm),
        Op::Div => softfloat::div(a, b, rm),
        Op::Sqrt => softfloat::sqrt(a, rm),
    }
}

fn check(op: Op, a: u64, b: u64) {
    for (fprc, rm) in MODES.into_iter().enumerate() {
        let want = host(op, a, b, fprc as u32);
        let got = soft(op, a, b, rm);
        assert_eq!(got, want, "{op:?} {a:#018x} {b:#018x} mode {fprc}: got {got:#018x}, want {want:#018x}");
    }
}

const OPS: [Op; 5] = [Op::Add, Op::Sub, Op::Mul, Op::Div, Op::Sqrt];

/// Edge-case operands: zeros, subnormals, normal boundaries, infinities, NaNs.
fn specials() -> Vec<u64> {
    let mut v = vec![
        0,
        1,
        2,
        3,
        0x000F_FFFF_FFFF_FFFF,
        0x0008_0000_0000_0000,
        0x0010_0000_0000_0000,
        0x0010_0000_0000_0001,
        0x001F_FFFF_FFFF_FFFF,
        0x3FF0_0000_0000_0000,
        0x3FF0_0000_0000_0001,
        0x3FEF_FFFF_FFFF_FFFF,
        0x4000_0000_0000_0000,
        0x4008_0000_0000_0000,
        0x3CA0_0000_0000_0000,
        0x3C90_0000_0000_0000,
        0x7FE0_0000_0000_0000,
        0x7FEF_FFFF_FFFF_FFFF,
        0x7FF0_0000_0000_0000,
        0x7FF8_0000_0000_0000,
        0x7FF0_0000_0000_0001,
        0x7FF4_0000_0000_1234,
        0x7FFC_0000_0000_5678,
        0x0360_0000_0000_0000,
        0x3460_0000_0000_0000,
        0x4340_0000_0000_0000,
        0x4330_0000_0000_0001,
    ];
    let neg: Vec<u64> = v.iter().map(|x| x | 1 << 63).collect();
    v.extend(neg);
    v
}

#[test]
fn edge_cases_match_the_fpu() {
    let s = specials();
    for &a in &s {
        for &b in &s {
            for op in OPS {
                check(op, a, b);
            }
        }
    }
}

/// A random double whose exponent is drawn to hit interesting ranges.
fn operand(rng: &mut StdRng) -> u64 {
    let sign = (rng.gen::<bool>() as u64) << 63;
    let frac = match rng.gen_range(0..4) {
        0 => rng.gen::<u64>() & ((1 << 52) - 1),
        // Few bits set: exact results and ties.
        1 => rng.gen::<u64>() & rng.gen::<u64>() & rng.gen::<u64>() & ((1 << 52) - 1),
        2 => ((1 << 52) - 1) ^ (rng.gen::<u64>() & rng.gen::<u64>() & ((1 << 52) - 1)),
        _ => (rng.gen::<u64>() & 0xFFF) << rng.gen_range(0..41),
    };
    let exp: u64 = match rng.gen_range(0..8) {
        0 => 0,
        1 => rng.gen_range(1..60),
        2 => rng.gen_range(1990..2047),
        3 => rng.gen_range(0..2048),
        4 => 2047,
        _ => rng.gen_range(900..1150),
    };
    sign | exp << 52 | frac
}

#[test]
fn random_operands_match_the_fpu() {
    let mut rng = StdRng::seed_from_u64(0x5eed);
    for _ in 0..400_000 {
        let a = operand(&mut rng);
        let b = match rng.gen_range(0..4) {
            // Close magnitudes: cancellation in add and sub.
            0 => a ^ (rng.gen::<u64>() & 0xFF) ^ ((rng.gen::<bool>() as u64) << 63),
            1 => {
                (a & 0xFFF0_0000_0000_0000).wrapping_add(rng.gen_range(0..64) << 52)
                    | (rng.gen::<u64>() & ((1 << 52) - 1))
            }
            _ => operand(&mut rng),
        };
        for op in OPS {
            check(op, a, b);
        }
    }
}

#[test]
fn fully_random_bits_match_the_fpu() {
    let mut rng = StdRng::seed_from_u64(7);
    for _ in 0..400_000 {
        let (a, b) = (rng.gen::<u64>(), rng.gen::<u64>());
        for op in OPS {
            check(op, a, b);
        }
    }
}

#[test]
fn i32_conversion_is_exact() {
    let mut rng = StdRng::seed_from_u64(3);
    let mut xs = vec![0, 1, -1, i32::MIN, i32::MAX, i32::MIN + 1, 1 << 30, -(1 << 30)];
    xs.extend((0..100_000).map(|_| rng.gen::<i32>()));
    for x in xs {
        assert_eq!(softfloat::from_i32(x), (x as f64).to_bits(), "{x}");
    }
}

#[test]
fn the_host_harness_honours_the_rounding_mode() {
    // 1 + 2^-60 is inexact: up and down must differ, or the checks above
    // compare round-to-nearest only.
    let (one, tiny) = (1f64.to_bits(), 2f64.powi(-60).to_bits());
    assert_eq!(host(Op::Add, one, tiny, 0), one);
    assert_eq!(host(Op::Add, one, tiny, 2), one + 1);
    assert_eq!(softfloat::add(one, tiny, Rounding::Up), one + 1);
    // Subnormals are kept, not flushed.
    let min_normal = 0x0010_0000_0000_0000;
    assert_eq!(host(Op::Mul, min_normal, 0.5f64.to_bits(), 0), 0x0008_0000_0000_0000);
}
