//! Light-client rules on synthetic chains.

use std::collections::BTreeMap;

use monero_lightclient::{
    chain::{
        seed_height, tags, BlockStatus, ChainHead, ChainView, CheckpointEntry, HeaderChain, PowVerifier,
        DEFAULT_MAX_FORK_DEPTH, KEEP_HEADERS, SEEDHASH_EPOCH_BLOCKS,
    },
    merkle,
    sim::{SimChain, UncheckedPow, SIM_BLOCK_TIME},
    store::{run_loading, Partial, StoredKey},
    Error, Hash,
};
use monero_oxide::block::BlockHeader;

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
    // A fork from deeper than the bound is refused; one from the bound is not.
    sim.mine_empty(DEFAULT_MAX_FORK_DEPTH + 1);
    let deep = *sim.chain.main_hash(sim.chain.tip().height - DEFAULT_MAX_FORK_DEPTH - 1).unwrap();
    let (h, root) = header(deep, tip.timestamp + 1, 16, 5);
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Err(Error::ForkTooDeep));
    let at_bound = *sim.chain.main_hash(sim.chain.tip().height - DEFAULT_MAX_FORK_DEPTH).unwrap();
    let (h, root) = header(at_bound, sim.chain.get(&at_bound).unwrap().timestamp + 1, 16, 8);
    sim.chain.submit_header(&h, &root, 1, &UncheckedPow).unwrap();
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
    let mut sim = SimChain::with_max_fork_depth(200);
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
    let mut sim = SimChain::with_max_fork_depth(160);
    let epoch = 3_002_368u64; // 1466 * 2048
    assert_eq!(epoch % 2048, 0);
    // Main goes just far enough past the switch: the fork starts 134 blocks
    // below its tip, within the chain's fork bound.
    while sim.chain.tip().height < epoch + 66 {
        sim.mine(&[]);
    }
    let main_seed = *sim.chain.main_hash(epoch).unwrap();
    // The previous seed block is in the checkpoint, below the height index.
    assert_eq!(sim.chain.main_hash(epoch - 2048), None);
    let old_seed = SimChain::checkpoint_hash(epoch - 2048);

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
    // The fork bound must stay below the kept history.
    let ok: Vec<CheckpointEntry> = (0..735u64)
        .map(|i| CheckpointEntry {
            height: 100 + i,
            hash: [i as u8; 32],
            timestamp: i,
            cumulative_difficulty: u128::from(i + 1),
        })
        .collect();
    assert_eq!(HeaderChain::from_checkpoint_with(&ok, &[], KEEP_HEADERS).err(), Some(Error::BadCheckpoint));
    assert_eq!(HeaderChain::from_checkpoint_with(&ok, &[], 7).unwrap().head().max_fork_depth, 7);
}

/// The light client as a program keeps it: the head, and each record under
/// its stored key.
struct Stored {
    head: ChainHead,
    records: BTreeMap<StoredKey, Vec<u8>>,
}

impl Stored {
    fn of(chain: &HeaderChain) -> Self {
        Stored { head: chain.head(), records: chain.records().into_iter().map(|(k, v)| (k, v.unwrap())).collect() }
    }

    /// Submit as a program would, on only the records the header needs, and
    /// store the changes.
    fn submit(&mut self, (header, root, count): &(Vec<u8>, Hash, u64)) -> Result<Hash, Error> {
        let records = &self.records;
        let head = self.head;
        let (out, chain, used) = run_loading(
            || HeaderChain::partial(head),
            |k| Ok::<_, ()>(records.get(k).cloned()),
            |c| c.submit_header(header, root, *count, &UncheckedPow),
        )
        .unwrap();
        // A program given exactly those records runs strictly to the same end.
        let mut strict = HeaderChain::partial(head);
        for (k, v) in &used {
            strict.load(k, v.as_deref()).unwrap();
        }
        strict.make_strict();
        assert_eq!(strict.submit_header(header, root, *count, &UncheckedPow), out);
        let mut changes = Vec::new();
        chain.changes(&mut changes);
        for (k, v) in changes {
            assert!(used.iter().any(|(u, _)| *u == k), "changed a record it was not given");
            match v {
                Some(v) => self.records.insert(k, v),
                None => self.records.remove(&k),
            };
        }
        self.head = chain.head();
        out
    }
}

/// Anyone may submit headers; competing branches settle on the heavier, back
/// and forth; and a program holding one record per account, given only the
/// records each header needs, keeps the same chain.
#[test]
fn competing_branches_settle_on_the_heaviest_with_only_the_records_needed() {
    let mut sim = SimChain::new();
    let mut stored = Stored::of(&sim.chain);
    let mine_on = |sim: &mut SimChain, stored: &mut Stored, parent: Hash| {
        let hash = sim.mine_on(parent, &[]);
        assert_eq!(stored.submit(&sim.submission(&hash)), Ok(hash));
        assert_eq!(stored.head, sim.chain.head());
        hash
    };
    let mut a = sim.chain.tip().hash;
    for _ in 0..5 {
        a = mine_on(&mut sim, &mut stored, a);
    }
    // Branch B from three below A's tip: it overtakes A at four blocks.
    let mut b = *sim.chain.main_hash(sim.chain.tip().height - 3).unwrap();
    for i in 0..5 {
        b = mine_on(&mut sim, &mut stored, b);
        assert_eq!(sim.chain.tip().hash, if i < 3 { a } else { b });
    }
    // A grows back past B: its displaced blocks kept their windows.
    for _ in 0..3 {
        a = mine_on(&mut sim, &mut stored, a);
    }
    assert_eq!(sim.chain.tip().hash, a);
    // Resubmitting a known header changes nothing.
    assert_eq!(stored.submit(&sim.submission(&b)), Ok(b));
    assert_eq!(stored.records, Stored::of(&sim.chain).records);
}

/// The height index and the header entries keep `KEEP_HEADERS` blocks; seed
/// blocks below are kept apart, so the chain goes on.
#[test]
fn old_headers_are_pruned() {
    let mut sim = SimChain::new();
    let start = sim.chain.tip().height;
    sim.mine_empty(KEEP_HEADERS + 2100);
    let tip = sim.chain.tip().height;
    let base = sim.chain.head().base;
    assert_eq!(base, tip - KEEP_HEADERS + 1);
    assert_eq!(sim.chain.main_hash(base - 1), None);
    assert!(sim.chain.main_hash(base).is_some());
    let records = sim.chain.records();
    let entries = records.iter().filter(|(k, _)| k[0] == tags::ENTRY).count() as u64;
    let main = records.iter().filter(|(k, _)| k[0] == tags::MAIN).count() as u64;
    assert_eq!((entries, main), (KEEP_HEADERS, KEEP_HEADERS));
    // Seed blocks of the pruned range moved to the seed table.
    let pruned_epoch = (start / SEEDHASH_EPOCH_BLOCKS + 1) * SEEDHASH_EPOCH_BLOCKS;
    assert!(pruned_epoch < base);
    assert!(records.iter().any(|(k, _)| k[0] == tags::SEED && k[1..] == pruned_epoch.to_le_bytes()));
    sim.mine(&[]);
}

impl Stored {
    /// Prune as a program would, on only the records the call needs.
    fn prune(&mut self, blocks: &[Hash]) -> Result<u64, Error> {
        let records = &self.records;
        let head = self.head;
        let (out, chain, used) = run_loading(
            || HeaderChain::partial(head),
            |k| Ok::<_, ()>(records.get(k).cloned()),
            |c| c.prune_fork(blocks),
        )
        .unwrap();
        let mut strict = HeaderChain::partial(head);
        for (k, v) in &used {
            strict.load(k, v.as_deref()).unwrap();
        }
        strict.make_strict();
        assert_eq!(strict.prune_fork(blocks), out);
        if out.is_ok() {
            let mut changes = Vec::new();
            chain.changes(&mut changes);
            for (k, v) in changes {
                assert!(used.iter().any(|(u, _)| *u == k), "changed a record it was not given");
                match v {
                    Some(v) => self.records.insert(k, v),
                    None => self.records.remove(&k),
                };
            }
            self.head = chain.head();
        }
        out
    }
}

/// Records of a fork block: its entry and its branch record.
fn fork_records(stored: &Stored, hash: &Hash) -> usize {
    stored.records.keys().filter(|k| (k[0] == tags::ENTRY || k[0] == tags::WINDOW) && k[1..] == hash[..]).count()
}

/// Forks past the bound can be pruned by anyone, and only those; a fork within
/// it can still win; pruning takes exactly the fork's records.
#[test]
fn deep_forks_are_pruned() {
    let depth = 5;
    let mut sim = SimChain::with_max_fork_depth(depth);
    let mut stored = Stored::of(&sim.chain);
    let mine_on = |sim: &mut SimChain, stored: &mut Stored, parent: Hash| {
        let hash = sim.mine_on(parent, &[]);
        assert_eq!(stored.submit(&sim.submission(&hash)), Ok(hash));
        hash
    };
    // Main A and a lighter fork F of three blocks from two below A's tip.
    let mut a = sim.chain.tip().hash;
    for _ in 0..4 {
        a = mine_on(&mut sim, &mut stored, a);
    }
    let mut f = *sim.chain.main_hash(sim.chain.tip().height - 2).unwrap();
    let mut fork = Vec::new();
    for _ in 0..2 {
        f = mine_on(&mut sim, &mut stored, f);
        fork.push(f);
    }
    assert_eq!(sim.chain.tip().hash, a);
    for h in &fork {
        assert_eq!(fork_records(&stored, h), 2);
    }
    // Within the bound: not prunable, nor is the main chain.
    assert_eq!(stored.prune(&fork), Err(Error::NotPrunable));
    assert_eq!(stored.prune(&[a]), Err(Error::NotPrunable));
    // A grows until F starts more than `depth` below its tip.
    let fork_height = sim.chain.get(&fork[0]).unwrap().height - 1;
    while sim.chain.tip().height - fork_height <= depth {
        assert!(sim.chain.tip().height - fork_height <= depth);
        a = mine_on(&mut sim, &mut stored, a);
    }
    // F can no longer grow.
    let (h, root) = header(f, sim.chain.get(&f).unwrap().timestamp + 120, 16, 4242);
    assert_eq!(sim.chain.submit_header(&h, &root, 1, &UncheckedPow), Err(Error::ForkTooDeep));
    assert_eq!(stored.submit(&(h, root, 1)), Err(Error::ForkTooDeep));
    // Anyone prunes it: exactly its records go, and an already pruned hash is skipped.
    let kept: Vec<_> = stored.records.keys().filter(|k| !fork.iter().any(|h| k[1..] == h[..])).cloned().collect();
    assert_eq!(stored.prune(&fork[..1]), Ok(1));
    assert_eq!(stored.prune(&fork), Ok(1));
    for h in &fork {
        assert_eq!(fork_records(&stored, h), 0);
        // A marker stays, so the block still reads as orphaned.
        assert!(stored.records.keys().any(|k| k[0] == tags::ORPHAN && k[1..] == h[..]));
    }
    assert_eq!(stored.records.keys().filter(|k| k[0] != tags::ORPHAN).cloned().collect::<Vec<_>>(), kept);
    sim.chain.prune_fork(&fork).unwrap();
    for h in &fork {
        assert_eq!(sim.chain.block_status(h), BlockStatus::Orphaned);
    }
    // The main chain goes on.
    mine_on(&mut sim, &mut stored, a);
}

/// A fork that wins a reorganisation within the bound is the main chain, and
/// the blocks it displaced are prunable only once deep enough.
#[test]
fn reorganised_blocks_are_pruned_once_deep() {
    let depth = 4;
    let mut sim = SimChain::with_max_fork_depth(depth);
    let mut stored = Stored::of(&sim.chain);
    let mine_on = |sim: &mut SimChain, stored: &mut Stored, parent: Hash| {
        let hash = sim.mine_on(parent, &[]);
        assert_eq!(stored.submit(&sim.submission(&hash)), Ok(hash));
        hash
    };
    let base = sim.chain.tip().hash;
    let mut a = base;
    let mut displaced = Vec::new();
    for _ in 0..2 {
        a = mine_on(&mut sim, &mut stored, a);
        displaced.push(a);
    }
    let mut b = base;
    for _ in 0..3 {
        b = mine_on(&mut sim, &mut stored, b);
    }
    assert_eq!(sim.chain.tip().hash, b, "B wins within the bound");
    assert_eq!(stored.prune(&displaced), Err(Error::NotPrunable));
    assert_eq!(stored.prune(&[b]), Err(Error::NotPrunable));
    for _ in 0..2 {
        b = mine_on(&mut sim, &mut stored, b);
    }
    // B's tip is now 5 above the fork point: A's blocks are past the bound.
    assert_eq!(stored.prune(&displaced), Ok(2));
    assert_eq!(stored.records.keys().filter(|k| k[0] == tags::ORPHAN).count(), 2);
    stored.records.retain(|k, _| k[0] != tags::ORPHAN);
    assert_eq!(stored.records, {
        let mut r = Stored::of(&sim.chain).records;
        r.retain(|k, _| !displaced.iter().any(|h| k[1..] == h[..]));
        r
    });
}
