//! The one-step check against full runs: honest witnesses of every kind of
//! step verify and step to the run's next root, and tampered ones are
//! refused. Heavy (a whole cache and a whole hash): run with `--release`.

use std::{
    cell::Cell,
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

use monero_randomx::{
    cache,
    commit::{self, cache_end, cache_start, hash_end, hash_start},
    machine::ARGON_STEPS,
    merkle,
    prover::{Run, SealedCache},
    run, verified_step,
    vm::{Kind, OPCODES},
    witness::{Opening, StepWitness},
    LightMemory, State, StepError, StepKind, Witness,
};

const KEY: &[u8] = b"zXMR stage 2 test key";
/// An input whose hash has a loop iteration with both scratchpad lines the
/// same (at step 3,752,477): its start reads one line twice, its end writes
/// it twice.
const INPUT: &[u8] = b"zXMR stage 2 test input\0";

fn sealed() -> Arc<SealedCache> {
    static CACHE: OnceLock<Arc<SealedCache>> = OnceLock::new();
    CACHE.get_or_init(|| Arc::new(SealedCache::new(cache(KEY).unwrap().0))).clone()
}

/// The one-step check, given the cache's programs as the attestation gives
/// those its cache claim stores: only a loop end asks for them.
fn verify(root: &[u8; 32], w: &[u8]) -> Result<[u8; 32], StepError> {
    let asked = Cell::new(false);
    let r = verified_step(root, w, || {
        asked.set(true);
        Some(sealed().programs.clone())
    });
    if asked.get() {
        let loop_end = matches!(borsh::from_slice(w), Ok(Witness::Running(s)) if s.state.kind() == StepKind::LoopEnd);
        assert!(loop_end, "only a loop end reads the programs");
    }
    r
}

fn decode(w: &[u8]) -> Witness {
    borsh::from_slice(w).unwrap()
}

fn running(w: &[u8]) -> StepWitness {
    match decode(w) {
        Witness::Running(s) => *s,
        w => panic!("not running: {w:?}"),
    }
}

/// `w` changed by `f`, encoded.
fn tamper(w: &[u8], f: impl FnOnce(&mut StepWitness)) -> Vec<u8> {
    let mut s = running(w);
    f(&mut s);
    borsh::to_vec(&Witness::Running(Box::new(s))).unwrap()
}

/// Check the step from the cursor: its witness takes the cursor's root to
/// the next one. Returns the root before, the witness and the root after.
fn check_step(run: &mut Run) -> ([u8; 32], Vec<u8>, [u8; 32]) {
    let before = run.root();
    let w = run.step_witness();
    let after = run.root();
    assert_eq!(verify(&before, &w), Ok(after), "step {}", run.step_index() - 1);
    (before, w, after)
}

fn proof_of(s: &mut StepWitness, region: usize) -> &mut Vec<[u8; 32]> {
    if region == 0 {
        &mut s.cache_proof
    } else {
        &mut s.scratchpad_proof
    }
}

/// Tampering with any part of a running witness is refused.
fn assert_tamper_refused(root: &[u8; 32], w: &[u8], after: &[u8; 32]) {
    let s = running(w);
    assert_eq!(verify(root, w), Ok(*after));
    // Another root.
    let mut other = *root;
    other[0] ^= 1;
    assert_eq!(verify(&other, w), Err(StepError::WrongRoot));
    // The state, the programs hash, the region roots.
    assert_eq!(verify(root, &tamper(w, |s| s.state.seed[0] ^= 1)), Err(StepError::WrongRoot));
    assert_eq!(verify(root, &tamper(w, |s| s.programs[0] ^= 1)), Err(StepError::WrongRoot));
    assert_eq!(verify(root, &tamper(w, |s| s.cache[0] ^= 1)), Err(StepError::WrongRoot));
    assert_eq!(verify(root, &tamper(w, |s| s.scratchpad[31] ^= 1)), Err(StepError::WrongRoot));
    // Trailing bytes.
    let mut long = w.to_vec();
    long.push(0);
    assert_eq!(verify(root, &long), Err(StepError::Decode));
    // Openings: one changed, one missing, one too many, a leaf hash read.
    for (i, o) in s.openings.iter().enumerate().step_by(s.openings.len().div_ceil(4).max(1)) {
        let changed = tamper(w, |s| match &mut s.openings[i] {
            Opening::Line(l) => l[13] ^= 0x40,
            Opening::Leaf(h) => h[5] ^= 1,
        });
        // A changed line may move later addresses, so the openings may no
        // longer fit either.
        let r = verify(root, &changed);
        assert!(matches!(r, Err(StepError::BadProof | StepError::BadOpenings)), "opening {i}: {r:?}");
        if let Opening::Line(l) = o {
            let leaf = tamper(w, |s| s.openings[i] = Opening::Leaf(merkle::leaf(l)));
            assert_eq!(verify(root, &leaf), Err(StepError::BadOpenings));
        }
    }
    if !s.openings.is_empty() {
        let fewer = tamper(w, |s| {
            s.openings.pop();
        });
        assert_eq!(verify(root, &fewer), Err(StepError::BadOpenings));
    }
    let more = tamper(w, |s| s.openings.push(Opening::Line([0; 64])));
    assert_eq!(verify(root, &more), Err(StepError::BadOpenings));
    // Proofs: a sibling changed, dropped or added.
    for proof in [0, 1] {
        let len = if proof == 0 { s.cache_proof.len() } else { s.scratchpad_proof.len() };
        if len > 0 {
            assert_eq!(verify(root, &tamper(w, |s| proof_of(s, proof)[len / 2][0] ^= 1)), Err(StepError::BadProof));
            assert_eq!(
                verify(
                    root,
                    &tamper(w, |s| {
                        proof_of(s, proof).pop();
                    })
                ),
                Err(StepError::BadProof)
            );
        }
        assert_eq!(verify(root, &tamper(w, |s| proof_of(s, proof).push([7; 32]))), Err(StepError::BadProof));
    }
    // A loop end refuses missing, changed or ill-formed programs.
    if s.state.kind() == StepKind::LoopEnd {
        assert_eq!(verified_step(root, w, || None), Err(StepError::BadPrograms));
        let mut changed = sealed().programs.clone();
        changed[3].instructions[10].imm32 ^= 1;
        assert_eq!(verified_step(root, w, || Some(changed)), Err(StepError::BadPrograms));
        let mut seven = sealed().programs.clone();
        seven.pop();
        assert_eq!(verified_step(root, w, || Some(seven)), Err(StepError::BadPrograms));
    }
}

/// The cache part, stepped with witnesses at the edges of every phase: the
/// first blocks (from `H0`), the first with a reference block, the passes'
/// boundaries, the last block, every superscalar program and the halted
/// state; its roots start and end where the claim functions say.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug: cargo test --release -p monero-randomx")]
fn cache_part_witnesses_verify() {
    let mut run = Run::cache(KEY).unwrap();
    assert_eq!(run.root(), cache_start(KEY).unwrap());
    let a = u64::from(ARGON_STEPS);
    let third = a / 3;
    let samples = [
        0,
        1,
        2,
        3,
        1000,
        third - 1,
        third,
        third + 1,
        2 * third,
        2 * third + 5,
        a - 1,
        a,
        a + 1,
        a + 2,
        a + 3,
        a + 4,
        a + 5,
        a + 6,
        a + 7,
        a + 8,
        a + 9,
    ];
    let mut tampered = 0;
    for s in samples {
        run.seek(s);
        let kind = run.state().kind();
        let (before, w, after) = check_step(&mut run);
        if s == 2 * third + 5 {
            // An Argon2d block of a later pass: 48 reads, 16 rewrites.
            let sw = running(&w);
            assert_eq!(sw.openings.len(), 48);
            assert_tamper_refused(&before, &w, &after);
            tampered += 1;
        }
        if kind == StepKind::Superscalar && s == a + 7 {
            // The last program: the step lands on the canonical halted root.
            assert!(run.state().is_halted());
        }
        if s == a + 8 {
            assert_eq!(kind, StepKind::Halted);
            assert_eq!(before, after, "a halted root steps to itself");
        }
    }
    assert_eq!(tampered, 1);
    assert_eq!(run.step_index(), a + 10);
    let end = run.root();
    let sealed = run.into_sealed().unwrap();
    assert_eq!(end, cache_end(&sealed.root(), &sealed.programs_hash));
    // The same cache as the plain run's.
    let theirs = sealed_cache_matches(&sealed);
    assert!(theirs);
    // A halted witness for another cache is refused.
    let w = borsh::to_vec(&Witness::CacheDone { cache: [1; 32], programs: sealed.programs_hash }).unwrap();
    assert_eq!(verify(&end, &w), Err(StepError::WrongRoot));
}

fn sealed_cache_matches(ours: &SealedCache) -> bool {
    let theirs = sealed();
    ours.root() == theirs.root() && ours.programs == theirs.programs && ours.programs_hash == theirs.programs_hash
}

/// What a hash-part test saw, by kind.
#[derive(Default)]
struct Coverage {
    kinds: BTreeMap<String, u32>,
}

impl Coverage {
    fn add(&mut self, name: impl Into<String>) -> u32 {
        let n = self.kinds.entry(name.into()).or_default();
        *n += 1;
        *n
    }

    fn get(&self, name: &str) -> u32 {
        self.kinds.get(name).copied().unwrap_or(0)
    }
}

/// The hash part, with a witness for every step but most VM instructions:
/// every loop start and end, every chunk, every program; the first
/// instructions of each type, many CBRANCHes (taken and not), ISTOREs,
/// FDIV/FSQRT/CFROUND, and one instruction in every 997. Its roots start at
/// `hash_start` and end at `hash_end(R)`, with the plain run's `R`.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug: cargo test --release -p monero-randomx")]
fn hash_part_witnesses_verify() {
    let sealed = sealed();
    let mut run = Run::hash(sealed.clone(), INPUT);
    assert_eq!(run.root(), hash_start(&sealed.root(), &sealed.programs_hash, INPUT));
    let mut seen = Coverage::default();
    let mut tampered = Coverage::default();
    let mut n = 0u64;
    while !run.state().is_halted() {
        let s = run.state();
        let kind = s.kind();
        let name = match kind {
            StepKind::Instruction => {
                let k = OPCODES[s.program.instructions[s.ip as usize].opcode as usize];
                format!("{k:?}")
            }
            k => format!("{k:?}"),
        };
        let busy = matches!(name.as_str(), "Istore" | "Cbranch" | "FdivM" | "FsqrtR" | "Cfround");
        let ip = s.ip;
        let check = kind != StepKind::Instruction
            || seen.get(&name) < 8
            || (busy && seen.get(&name) < 400)
            || n.is_multiple_of(997);
        n += 1;
        if !check {
            run.advance();
            continue;
        }
        seen.add(&name);
        let (before, w, after) = check_step(&mut run);
        let sw = running(&w);
        let mut tag = name.clone();
        match kind {
            StepKind::Instruction if name == "Cbranch" && run.state().ip != ip + 1 => tag = "Cbranch taken".into(),
            StepKind::LoopStart if sw.openings.len() == 1 => tag = "LoopStart, one line".into(),
            StepKind::LoopEnd if sw.openings.iter().filter(|o| matches!(o, Opening::Leaf(_))).count() == 1 => {
                tag = "LoopEnd, one line".into()
            }
            _ => {}
        }
        if tag != name {
            seen.add(&tag);
        }
        if tampered.get(&tag) == 0
            && matches!(
                tag.as_str(),
                "FillScratchpad"
                    | "LoopStart"
                    | "LoopStart, one line"
                    | "LoopEnd"
                    | "LoopEnd, one line"
                    | "Istore"
                    | "IaddM"
                    | "Cbranch taken"
                    | "HashScratchpad"
                    | "GenerateProgram"
                    | "Finalize"
            )
        {
            assert_tamper_refused(&before, &w, &after);
            tampered.add(&tag);
        }
    }
    let r = run.state().result().unwrap();
    assert_eq!(run.root(), hash_end(&r));
    // The halted root steps to itself; a halted witness of another R does not.
    let (before, w, after) = check_step(&mut run);
    assert_eq!(before, after);
    assert!(matches!(decode(&w), Witness::HashDone { .. }));
    let other = borsh::to_vec(&Witness::HashDone { hash: [0; 32] }).unwrap();
    assert_eq!(verify(&before, &other), Err(StepError::WrongRoot));

    // The plain run's hash.
    let mut state = State::hash(sealed.programs.clone(), INPUT);
    run_plain(&mut state, &sealed);
    assert_eq!(state.result(), Some(r));

    for (k, v) in &seen.kinds {
        println!("{k}: {v} checked");
    }
    for kind in OPCODES.iter().filter(|k| **k != Kind::Nop) {
        assert!(seen.get(&format!("{kind:?}")) > 0, "{kind:?} checked");
    }
    for k in [
        "HashInput",
        "FillScratchpad",
        "GenerateProgram",
        "LoopStart",
        "LoopEnd",
        "ProgramEnd",
        "HashScratchpad",
        "Finalize",
        "Cbranch taken",
        "LoopStart, one line",
        "LoopEnd, one line",
    ] {
        assert!(seen.get(k) > 0, "{k} checked");
    }
    assert_eq!(seen.get("LoopStart"), 8 * 2048);
    assert_eq!(seen.get("GenerateProgram"), 8);
    for k in ["Istore", "LoopEnd", "LoopEnd, one line", "LoopStart, one line", "FillScratchpad", "HashScratchpad"] {
        assert_eq!(tampered.get(k), 1, "{k} tampered");
    }
}

fn run_plain(state: &mut State, sealed: &SealedCache) {
    run(state, &mut LightMemory::new(&sealed.memory));
}

/// Witnesses of a step taken back and forth through checkpoints are the
/// same as the first time, and a root at a step does not depend on how the
/// cursor got there.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug: cargo test --release -p monero-randomx")]
fn checkpoints_give_the_same_roots_and_witnesses() {
    let sealed = sealed();
    let mut run = Run::hash(sealed.clone(), INPUT);
    let points = [300_000u64, 70_000, 4_000_000, 65_536, 65_535, 1_234_567, 0, 2_000_000];
    let mut first = BTreeMap::new();
    for &p in &points {
        first.insert(p, (run.root_at(p), run.witness_at(p)));
    }
    let mut fresh = Run::hash(sealed, INPUT);
    for &p in points.iter().rev() {
        assert_eq!((fresh.root_at(p), fresh.witness_at(p)), first[&p], "step {p}");
    }
    assert!(run.checkpoints().count() > 10);
    let w = &first[&4_000_000].1;
    assert_eq!(verify(&first[&4_000_000].0, w), Ok(run.root_at(4_000_001)));
}

/// The id names the version and constants; the claim functions are what
/// the runs start and end at (checked above) and differ by domain.
#[test]
fn the_machine_id_and_roots_are_distinct() {
    let id = commit::machine_id();
    assert_eq!(id, commit::machine_id());
    let r = [9u8; 32];
    assert_ne!(hash_end(&r), cache_end(&r, &r));
    assert_ne!(hash_start(&r, &r, b"x"), hash_start(&r, &r, b"y"));
    assert_ne!(cache_start(b"a").unwrap(), cache_start(b"b").unwrap());
    assert!(cache_start(&[0; 61]).is_none());
}
