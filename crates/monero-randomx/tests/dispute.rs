//! Real disputes in the attestation (`monero_lightclient::fraud`) on the RandomX
//! step machine: claims of a whole cache part or hash part, bisected to one
//! step by parties answering from full runs ([`Run`]), and settled by
//! [`RandomX::step`] on the step's witness. Heavy: run with `--release`.

use std::sync::Arc;

use monero_lightclient::{
    attestation::{Attestation, PowMode},
    block::hash_block,
    chain::seed_height,
    fraud::{
        AccountId, CacheCommit, CacheWork, Closed, Dispute, DisputeId, FraudProofParams, HeaderWork, Payout, Root,
        Settlement, StepMachine,
    },
    merkle,
    sim::SimChain,
    Error, Hash,
};
use monero_oxide::{block::BlockHeader, primitives::keccak256};
use monero_randomx::{
    cache,
    fraud::RandomX,
    prover::{Run, SealedCache},
    witness::Opening,
    Witness,
};

const RESPONSE: u64 = 100;
const STAKE: u128 = 1000;
const CHALLENGER_BOND: u128 = 30;
const RELAY: AccountId = [1; 32];
const LIAR: AccountId = [3; 32];
const WATCHER: AccountId = [4; 32];
const SHILL: AccountId = [6; 32];

fn attestation(split: u32) -> (Attestation, u64) {
    let sim = SimChain::new();
    let now = sim.chain.tip().timestamp;
    let params = FraudProofParams {
        machine: RandomX.id(),
        challenge_window: 1000,
        response_window: RESPONSE,
        stake: STAKE,
        burn_bps: 5000,
        withdraw_delay: 1000,
        challenger_bond: CHALLENGER_BOND,
        split,
    };
    let mut att = Attestation::from_chain(sim.chain, PowMode::FraudProof(params), 1, now);
    for relayer in [RELAY, LIAR] {
        att.stake(&relayer, now).unwrap();
    }
    (att, now)
}

/// What the watcher who won takes: its bond back and half the stake; the
/// other half is burnt.
fn won() -> Settlement {
    Settlement { payouts: vec![Payout { to: WATCHER, amount: CHALLENGER_BOND + STAKE / 2 }], burnt: STAKE / 2 }
}

/// How a challenger picks a part.
#[derive(Clone, Copy)]
enum Challenger {
    /// The first part whose end it disagrees with.
    Honest,
    /// Always the first part, whatever the roots.
    Liar,
}

/// A forged root, for the claimant's story past the step it forges from.
fn forged(step: u64) -> Root {
    keccak256(step.to_le_bytes())
}

/// Play the dispute `id` out. The claimant tells the truth (from `truth`)
/// before step `forge_from` and forged roots from it on, and gives the true
/// witness of the last step; the challenger answers as `challenger` says,
/// from `truth`. Keeps a checkpoint at the agreed step, as a party would.
/// Returns the payouts and the bisection rounds.
fn play(
    att: &mut Attestation,
    now: &mut u64,
    id: &DisputeId,
    claimant: &AccountId,
    truth: &mut Run,
    forge_from: u64,
    challenger: Challenger,
) -> (Settlement, u32) {
    let split = att.fraud_params().unwrap().split;
    let mut rounds = 0;
    loop {
        let d: Dispute = att.fraud().dispute(id).unwrap().clone();
        if d.hi - d.lo == 1 {
            let w = truth.witness_at(d.lo);
            // A witness that does not open the agreed root is refused, and
            // the claimant may try again.
            let mut bad: Witness = borsh::from_slice(&w).unwrap();
            if let Witness::Running(s) = &mut bad {
                s.state.seed[7] ^= 1;
                s.openings.push(Opening::Line([0; 64]));
            }
            let bad = borsh::to_vec(&bad).unwrap();
            assert_eq!(att.one_step(claimant, id, &bad, &RandomX, *now), Err(Error::BadWitness));
            println!("one step at {} ({} witness bytes)", d.lo, w.len());
            return (att.one_step(claimant, id, &w, &RandomX, *now).unwrap(), rounds);
        }
        let parts = d.parts(split);
        let points = d.points(parts);
        let roots: Vec<Root> = points[1..parts as usize]
            .iter()
            .map(|&p| if p >= forge_from { forged(p) } else { truth.root_at(p) })
            .collect();
        *now += RESPONSE / 2;
        att.bisect(claimant, id, roots, *now).unwrap();
        let d = att.fraud().dispute(id).unwrap().clone();
        let index = match challenger {
            Challenger::Honest => (0..parts)
                .find(|&j| {
                    let end = if j + 1 == parts { d.hi_root } else { d.roots[j as usize] };
                    end != truth.root_at(points[j as usize + 1])
                })
                .expect("a disputed range has a false end"),
            Challenger::Liar => 0,
        };
        *now += RESPONSE / 2;
        att.choose(&id.1, id, index, *now).unwrap();
        let d = att.fraud().dispute(id).unwrap();
        truth.seek(d.lo);
        truth.checkpoint();
        truth.retain_checkpoints(d.lo..=d.hi);
        rounds += 1;
    }
}

/// A header claimed with a forged `R` (all zero, so it meets any
/// difficulty) whose run is true up to a step in the middle of the hash part
/// and forged after: a watcher bisects the whole hash part (some 4.2M
/// steps) down to that step, and the claimant's own witness of it convicts
/// it.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug: cargo test --release -p monero-randomx")]
fn a_forged_hash_loses_a_real_dispute() {
    let (mut att, mut now) = attestation(2);
    // A header on the tip, and the true cache of its seed.
    let tip = *att.chain().tip();
    let bytes = BlockHeader {
        hardfork_version: 16,
        hardfork_signal: 16,
        timestamp: tip.timestamp + 120,
        previous: tip.hash,
        nonce: 1,
    }
    .serialize();
    let leaves = vec![keccak256([&tip.hash[..], &[1]].concat())];
    let root = merkle::root(&leaves).unwrap();
    let blob = hash_block(&bytes, &root, 1).unwrap().pow_blob;
    let key: Hash = SimChain::checkpoint_hash(seed_height(tip.height + 1));
    let sealed = Arc::new(SealedCache::new(cache(&key).unwrap().0));
    let commit = CacheCommit { root: sealed.root(), programs: sealed.programs_hash };
    let programs = borsh::to_vec(&sealed.programs).unwrap();
    let cache_claim =
        att.claim_cache(&RELAY, &CacheWork { key, commit, steps: 786_440 }, &programs, &RandomX, now).unwrap();

    let mut truth = Run::hash(sealed, &blob);
    let steps = truth.run_to_end();
    let r = truth.state().result().unwrap();
    assert_eq!(truth.root(), RandomX.hash_end(&r));
    assert_eq!(truth.root_at(0), RandomX.hash_start(&commit, &blob));

    let forge_from = 2_345_678;
    let work = HeaderWork { r: [0; 32], steps, cache: cache_claim, parent: None };
    assert_ne!(work.r, r);
    let claim = att.claim_header(&LIAR, &bytes, &root, 1, &work, now).unwrap();
    let id = att.challenge(&WATCHER, &claim, &RandomX, now).unwrap();
    let (out, rounds) = play(&mut att, &mut now, &id, &LIAR, &mut truth, forge_from, Challenger::Honest);
    println!("{steps} steps, {rounds} rounds");
    assert_eq!(out, won());
    assert_eq!(att.fraud().closed(&claim), Some(&Closed::Rejected));
    assert!(rounds >= 22);
}

/// A cache claim with a forged root, true up to a step in the second
/// Argon2d pass, loses to a watcher bisecting the cache part 16 ways at a
/// time; the true claim of the same seed survives a challenger who lies
/// about every split.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug: cargo test --release -p monero-randomx")]
fn a_forged_cache_loses_and_a_true_one_survives() {
    let (mut att, mut now) = attestation(16);
    let key: Hash = [0x5e; 32];
    let mut truth = Run::cache(&key).unwrap();
    let steps = truth.run_to_end();
    assert_eq!(steps, 786_440);
    let (root, programs) = truth.cache_commit().unwrap();
    let commit = CacheCommit { root, programs };
    let programs = borsh::to_vec(&truth.state().superscalar).unwrap();
    // Programs that are not the commitment's are refused.
    let mut other = truth.state().superscalar.clone();
    other.swap(0, 1);
    let other = borsh::to_vec(&other).unwrap();
    assert_eq!(
        att.claim_cache(&RELAY, &CacheWork { key, commit, steps }, &other, &RandomX, now),
        Err(Error::BadPrograms)
    );
    assert_eq!(
        att.claim_cache(&RELAY, &CacheWork { key, commit, steps }, &[1, 2], &RandomX, now),
        Err(Error::BadPrograms)
    );
    assert_eq!(truth.root(), RandomX.cache_end(&commit));

    let mut forged_commit = commit;
    forged_commit.root[0] ^= 1;
    let claim =
        att.claim_cache(&LIAR, &CacheWork { key, commit: forged_commit, steps }, &programs, &RandomX, now).unwrap();
    let id = att.challenge(&WATCHER, &claim, &RandomX, now).unwrap();
    let (out, rounds) = play(&mut att, &mut now, &id, &LIAR, &mut truth, 400_000, Challenger::Honest);
    println!("forged cache: {rounds} rounds");
    assert_eq!(out, won());
    assert_eq!(att.fraud().closed(&claim), Some(&Closed::Rejected));
    assert!(rounds >= 5);

    let claim = att.claim_cache(&RELAY, &CacheWork { key, commit, steps }, &programs, &RandomX, now).unwrap();
    let id = att.challenge(&SHILL, &claim, &RandomX, now).unwrap();
    truth.retain_checkpoints(0..=0);
    let (out, rounds) = play(&mut att, &mut now, &id, &RELAY, &mut truth, u64::MAX, Challenger::Liar);
    println!("true cache: {rounds} rounds");
    assert_eq!(out, Settlement::pay(RELAY, CHALLENGER_BOND));
    assert!(att.fraud().claim(&claim).is_some());
}

/// A dispute steered by a challenger to a loop end (the step that runs the
/// superscalar programs) is settled from the programs the cache claim
/// stores: the loop end's witness carries none, and the claimant, true
/// there, wins. (Its `R` is forged, all zero to meet the synthetic
/// difficulty, but the challenger picks a part in the true middle.)
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug: cargo test --release -p monero-randomx")]
fn a_loop_end_reads_the_programs_its_cache_claim_stores() {
    let (mut att, mut now) = attestation(16);
    let tip = *att.chain().tip();
    let bytes = BlockHeader {
        hardfork_version: 16,
        hardfork_signal: 16,
        timestamp: tip.timestamp + 120,
        previous: tip.hash,
        nonce: 2,
    }
    .serialize();
    let leaves = vec![keccak256([&tip.hash[..], &[2]].concat())];
    let root = merkle::root(&leaves).unwrap();
    let blob = hash_block(&bytes, &root, 1).unwrap().pow_blob;
    let key: Hash = SimChain::checkpoint_hash(seed_height(tip.height + 1));
    let sealed = Arc::new(SealedCache::new(cache(&key).unwrap().0));
    let commit = CacheCommit { root: sealed.root(), programs: sealed.programs_hash };
    let programs = borsh::to_vec(&sealed.programs).unwrap();
    let cache_claim =
        att.claim_cache(&RELAY, &CacheWork { key, commit, steps: 786_440 }, &programs, &RandomX, now).unwrap();
    assert_eq!(att.fraud().programs(&cache_claim), Some(&programs[..]));

    let mut truth = Run::hash(sealed, &blob);
    let steps = truth.run_to_end();
    // A loop end in the middle of the run.
    truth.seek(2_000_000);
    while truth.state().kind() != monero_randomx::StepKind::LoopEnd {
        truth.advance();
    }
    let target = truth.step_index();
    let work = HeaderWork { r: [0; 32], steps, cache: cache_claim, parent: None };
    let claim = att.claim_header(&RELAY, &bytes, &root, 1, &work, now).unwrap();
    let id = att.challenge(&SHILL, &claim, &RandomX, now).unwrap();
    loop {
        let d: Dispute = att.fraud().dispute(&id).unwrap().clone();
        if d.hi - d.lo == 1 {
            assert_eq!(d.lo, target);
            let w = truth.witness_at(d.lo);
            println!("loop end at {target}: {} witness bytes", w.len());
            assert!(w.len() < 12_000, "the witness carries no programs");
            let out = att.one_step(&RELAY, &id, &w, &RandomX, now).unwrap();
            assert_eq!(out, Settlement::pay(RELAY, CHALLENGER_BOND));
            break;
        }
        let parts = d.parts(16);
        let points = d.points(parts);
        let roots: Vec<Root> = points[1..parts as usize].iter().map(|&p| truth.root_at(p)).collect();
        now += RESPONSE / 2;
        att.bisect(&RELAY, &id, roots, now).unwrap();
        let index = (0..parts).find(|&j| points[j as usize] <= target && target < points[j as usize + 1]).unwrap();
        now += RESPONSE / 2;
        att.choose(&SHILL, &id, index, now).unwrap();
    }
}
