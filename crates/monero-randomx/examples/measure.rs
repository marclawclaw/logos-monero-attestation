//! Measure the step machine: steps per kind, host time, the most lines each
//! kind of step reads and writes, and the state's encoded size.
//!
//! `cargo run --release -p monero-randomx --example measure`

use std::{collections::BTreeMap, time::Instant};

use monero_randomx::{cache, hash, step, LightMemory, Line, Memory, Region, State, StepKind};

/// Counts the lines each step touches.
struct Counting<'a, M> {
    inner: &'a mut M,
    reads: u32,
    writes: u32,
}

impl<M: Memory> Memory for Counting<'_, M> {
    fn read(&mut self, region: Region, index: u32) -> Line {
        self.reads += 1;
        self.inner.read(region, index)
    }
    fn write(&mut self, region: Region, index: u32, line: &Line) {
        self.writes += 1;
        self.inner.write(region, index, line)
    }
}

/// Step to the end, recording per kind the most reads and writes of a step
/// and the largest encoded state seen at the start of a step of that kind
/// (sampled every 4096 steps, and at each kind's first step).
fn profile<M: Memory>(state: &mut State, mem: &mut M, out: &mut BTreeMap<StepKind, (u32, u32, usize)>) {
    let mut n = 0u64;
    while !state.is_halted() {
        let kind = state.kind();
        let entry = out.entry(kind).or_insert((0, 0, 0));
        if n.is_multiple_of(4096) || entry.2 == 0 {
            entry.2 = entry.2.max(borsh::to_vec(&*state).unwrap().len());
        }
        let mut c = Counting { inner: mem, reads: 0, writes: 0 };
        step(state, &mut c);
        entry.0 = entry.0.max(c.reads);
        entry.1 = entry.1.max(c.writes);
        n += 1;
    }
}

fn main() {
    let key = b"test key 000";
    let t = Instant::now();
    let (c, cache_counts) = cache(key).unwrap();
    println!("cache: {:.2?}, {} steps", t.elapsed(), cache_counts.total());
    for kind in StepKind::ALL {
        if cache_counts.get(kind) > 0 {
            println!("  {kind:?}: {}", cache_counts.get(kind));
        }
    }

    let inputs: [&[u8]; 3] = [b"This is a test", b"Lorem ipsum dolor sit amet", &[0x5a; 76]];
    for input in inputs {
        let t = Instant::now();
        let (r, counts) = hash(&c, input);
        println!("hash of {} bytes: {:.2?}, {} steps, R = {}", input.len(), t.elapsed(), counts.total(), hex(&r));
        for kind in StepKind::ALL {
            if counts.get(kind) > 0 {
                println!("  {kind:?}: {}", counts.get(kind));
            }
        }
    }

    // Accesses and state sizes: the hash part on a light memory, the cache
    // part on a fresh one (repeated: the counting wrapper slows it down).
    let mut table = BTreeMap::new();
    let mut state = State::hash(c.programs.clone(), b"This is a test");
    profile(&mut state, &mut LightMemory::new(&c.memory), &mut table);
    let mut state = State::cache(key).unwrap();
    let mut full = monero_randomx::FullMemory::new();
    profile(&mut state, &mut full, &mut table);
    println!("halted cache state: {} bytes", borsh::to_vec(&state).unwrap().len());
    println!("most lines per step (reads, writes) and largest encoded state:");
    for (kind, (r, w, size)) in table {
        println!("  {kind:?}: {r} reads, {w} writes, state {size} bytes");
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
