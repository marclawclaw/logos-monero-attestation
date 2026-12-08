//! Light-client rules on synthetic chains.

use monero_oxide::block::BlockHeader;
use zxmr_monero::{
    chain::{seed_height, ChainView, CheckpointEntry, HeaderChain, PowVerifier},
    merkle,
    sim::{SimChain, UncheckedPow, SIM_BLOCK_TIME},
    Error, Hash,
};

/// Accepts a block only if it is checked with this seed.
struct SeedIs(Hash);

impl PowVerifier for SeedIs {
    fn verify(&self, seed: &Hash, _: &[u8], _: u128) -> bool {
        *seed == self.0
    }
}

fn header(prev: Hash, timestamp: u64, version: u8, nonce: u32) -> (Vec<u8>, Hash) {
    let h = BlockHeader { hardfork_version: version, hardfork_signal: version, timestamp, previous: prev, nonce }
        .serialize();
    (h, merkle::root(&[[nonce as u8; 32]]).unwrap())
}

#[test]
fn heavier_fork_reorganises() {
    let mut sim = SimChain::new();
    let tx = [7u8; 32];
    let fork_point = sim.chain.tip().hash;
    let a = sim.mine(&[tx]);
    sim.mine_empty(2);
    let proof_a = sim.prove_in(&a, &tx);
    assert_eq!(sim.chain.verify_inclusion(&tx, &proof_a).unwrap().confirmations, 3);

    // A competing branch, equal length then longer.
    let mut tip = fork_point;
    for _ in 0..3 {
        tip = sim.mine_on(tip, &[]);
    }
    assert_eq!(sim.chain.verify_inclusion(&tx, &proof_a).unwrap().confirmations, 3, "ties keep the first seen");
    tip = sim.mine_on(tip, &[]);
    assert_eq!(sim.chain.tip().hash, tip);
    assert_eq!(sim.chain.verify_inclusion(&tx, &proof_a), Err(Error::NotInMainChain));

    // The transaction mined on the new branch is found there.
    let b = sim.mine(&[tx]);
    let at = sim.chain.verify_inclusion(&tx, &sim.prove_in(&b, &tx)).unwrap();
    assert_eq!(at.confirmations, 1);
    assert_eq!(sim.chain.main_hash(at.height), Some(&b));
}

#[test]
fn header_rules() {
    let mut sim = SimChain::new();
    let tip = *sim.chain.tip();
    // Timestamp below the median of the last 60 blocks.
    let (h, root) = header(tip.hash, tip.timestamp - 31 * SIM_BLOCK_TIME, 16, 1);
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Err(Error::TimestampTooEarly));
    // Exactly the median is fine (60 timestamps: mean of the 30th and 31st newest); one second less is not.
    let median = tip.timestamp - 29 * SIM_BLOCK_TIME - SIM_BLOCK_TIME / 2;
    let (h, root) = header(tip.hash, median - 1, 16, 7);
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Err(Error::TimestampTooEarly));
    let (h, root) = header(tip.hash, median, 16, 2);
    sim.chain.submit_header(&h, &root, 1, &UncheckedPow).unwrap();
    // Pre-RandomX versions.
    let (h, root) = header(tip.hash, tip.timestamp + 1, 11, 3);
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Err(Error::UnsupportedHardFork));
    // Unknown parent.
    let (h, root) = header([9; 32], tip.timestamp + 1, 16, 4);
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Err(Error::UnknownParent));
    // A fork from deep in the checkpoint lacks the history to compute its difficulty.
    let deep = *sim.chain.main_hash(sim.chain.tip().height - 700).unwrap();
    let (h, root) = header(deep, tip.timestamp, 16, 5);
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Err(Error::InsufficientHistory));
    // Trailing bytes after the header.
    let (mut h, root) = header(tip.hash, tip.timestamp + 1, 16, 6);
    h.push(0);
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Err(Error::MalformedHeader));
}

#[test]
fn resubmission_is_idempotent() {
    let mut sim = SimChain::new();
    let tip = *sim.chain.tip();
    let (h, root) = header(tip.hash, tip.timestamp + 120, 16, 1);
    let a = sim.chain.submit_header(&h, &root, 1, &UncheckedPow).unwrap();
    let height = sim.chain.tip().height;
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Ok(a));
    assert_eq!(sim.chain.tip().height, height);
}

#[test]
fn heavier_beats_longer() {
    // Branch A keeps the target spacing; branch B's blocks come one second
    // apart, so once they enter the difficulty window its blocks get harder.
    let mut sim = SimChain::new();
    let fork = sim.chain.tip().hash;
    let mut a = fork;
    for _ in 0..151 {
        a = sim.mine_on(a, &[]);
    }
    let mut b = fork;
    for _ in 0..150 {
        b = sim.mine_with(b, 1, &[], &UncheckedPow).unwrap();
    }
    let (ea, eb) = (*sim.chain.get(&a).unwrap(), *sim.chain.get(&b).unwrap());
    assert!(eb.height < ea.height);
    assert!(eb.cumulative_difficulty > ea.cumulative_difficulty);
    assert_eq!(sim.chain.tip().hash, b, "the heaviest branch wins, not the longest");
}

#[test]
fn seed_heights() {
    assert_eq!(seed_height(2048 + 64), 0);
    assert_eq!(seed_height(2048 + 65), 2048);
    assert_eq!(seed_height(4096 + 64), 2048);
    assert_eq!(seed_height(4096 + 65), 4096);
}

#[test]
fn a_fork_uses_its_own_seed_block() {
    let mut sim = SimChain::new();
    let epoch = 3_002_368u64; // 1466 * 2048
    assert_eq!(epoch % 2048, 0);
    while sim.chain.tip().height < epoch + 200 {
        sim.mine(&[]);
    }
    let main_seed = *sim.chain.main_hash(epoch).unwrap();
    let old_seed = *sim.chain.main_hash(epoch - 2048).unwrap();

    // A lighter fork from before the seed block, which never becomes main.
    let mut tip = *sim.chain.main_hash(epoch - 68).unwrap();
    let mut fork_seed = [0; 32];
    for height in epoch - 67..epoch + 65 {
        // Up to the switch, blocks use the previous epoch's seed, from the main chain.
        assert_eq!(seed_height(height), epoch - 2048);
        tip = sim.mine_with(tip, SIM_BLOCK_TIME, &[], &SeedIs(old_seed)).unwrap();
        if height == epoch {
            fork_seed = tip;
        }
    }
    assert_ne!(fork_seed, main_seed);
    assert_eq!(seed_height(epoch + 65), epoch);
    assert_eq!(sim.mine_with(tip, SIM_BLOCK_TIME, &[], &SeedIs(main_seed)), Err(Error::BadProofOfWork));
    sim.mine_with(tip, SIM_BLOCK_TIME, &[], &SeedIs(fork_seed)).unwrap();
    assert_ne!(sim.chain.tip().hash, fork_seed);
    // On the main chain, the main chain's seed block.
    let main_parent = *sim.chain.main_hash(epoch + 64).unwrap();
    let (h, root) = header(main_parent, sim.chain.get(&main_parent).unwrap().timestamp + 1, 16, 99);
    sim.chain.submit_header(&h, &root, 1, &SeedIs(main_seed)).unwrap();
}

#[test]
fn checkpoints_are_validated() {
    let entries: Vec<CheckpointEntry> = (0..735u64)
        .map(|i| CheckpointEntry {
            height: 100 + i,
            hash: [i as u8; 32],
            timestamp: i,
            cumulative_difficulty: u128::from(i + 1),
        })
        .collect();
    assert!(HeaderChain::from_checkpoint(&entries, &[]).is_ok());
    assert_eq!(HeaderChain::from_checkpoint(&entries[1..], &[]).err(), Some(Error::BadCheckpoint));
    let mut gap = entries.clone();
    gap[10].height += 1;
    assert_eq!(HeaderChain::from_checkpoint(&gap, &[]).err(), Some(Error::BadCheckpoint));
    let mut flat = entries;
    flat[10].cumulative_difficulty = flat[9].cumulative_difficulty;
    assert_eq!(HeaderChain::from_checkpoint(&flat, &[]).err(), Some(Error::BadCheckpoint));
}
