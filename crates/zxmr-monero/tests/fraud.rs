//! Optimistic headers with fraud proofs, on a toy step machine: claims,
//! windows, bisection disputes, bonds, and the final-only view markets read.

use std::collections::BTreeMap;

use monero_oxide::{block::BlockHeader, primitives::keccak256};
use zxmr_monero::{
    attestation::{Attestation, AttestationConfig, AttestationHead, PowMode},
    block::{hash_block, InclusionProof},
    chain::{seed_height, BlockStatus, ChainView, HeaderEntry, SEEDHASH_EPOCH_BLOCKS},
    fraud::{
        AccountId, CacheCommit, ClaimId, ClaimState, Closed, Dispute, DisputeId, FraudProofParams, HeaderWork, Party,
        Payout, Root, StepMachine,
    },
    merkle,
    sim::SimChain,
    store::{run_loading, Partial, StoredKey},
    Error, Hash,
};

// ---------------------------------------------------------------------------
// The toy machine.

/// A toy machine's state: a Keccak chain of `steps` links from a start
/// derived from the input, then halted.
#[derive(Clone, Debug, PartialEq, Eq)]
enum S {
    Cache { key: Hash, i: u64, acc: Hash },
    Hash { commit: CacheCommit, i: u64, acc: Hash },
    CacheDone(CacheCommit),
    HashDone(Hash),
}

impl S {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            S::Cache { key, i, acc } => {
                out.push(0);
                out.extend_from_slice(key);
                out.extend_from_slice(&i.to_le_bytes());
                out.extend_from_slice(acc);
            }
            S::Hash { commit, i, acc } => {
                out.push(1);
                out.extend_from_slice(&commit.root);
                out.extend_from_slice(&commit.programs);
                out.extend_from_slice(&i.to_le_bytes());
                out.extend_from_slice(acc);
            }
            S::CacheDone(c) => {
                out.push(2);
                out.extend_from_slice(&c.root);
                out.extend_from_slice(&c.programs);
            }
            S::HashDone(r) => {
                out.push(3);
                out.extend_from_slice(r);
            }
        }
        out
    }

    fn decode(b: &[u8]) -> Option<S> {
        let h = |b: &[u8]| -> Hash { b.try_into().unwrap() };
        let n = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
        Some(match (b.first()?, b.len()) {
            (0, 73) => S::Cache { key: h(&b[1..33]), i: n(&b[33..41]), acc: h(&b[41..73]) },
            (1, 105) => S::Hash {
                commit: CacheCommit { root: h(&b[1..33]), programs: h(&b[33..65]) },
                i: n(&b[65..73]),
                acc: h(&b[73..105]),
            },
            (2, 65) => S::CacheDone(CacheCommit { root: h(&b[1..33]), programs: h(&b[33..65]) }),
            (3, 33) => S::HashDone(h(&b[1..33])),
            _ => return None,
        })
    }

    fn root(&self) -> Root {
        keccak256(self.encode())
    }
}

/// A toy RandomX: its cache is `CACHE_STEPS` links of a Keccak chain from
/// the key, its hash `HASH_STEPS` links from the cache and the blob. A
/// state's root is the Keccak of its encoding, and a step's witness is that
/// encoding: the preimage.
#[derive(Clone, Copy)]
struct Toy;

const CACHE_STEPS: u64 = 37;
const HASH_STEPS: u64 = 50;

impl Toy {
    fn next(s: &S) -> S {
        match s {
            S::Cache { key, i, acc } if i + 1 == CACHE_STEPS => {
                S::CacheDone(CacheCommit { root: keccak256(acc), programs: keccak256(key) })
            }
            S::Cache { key, i, acc } => S::Cache { key: *key, i: i + 1, acc: keccak256(acc) },
            S::Hash { acc, i, .. } if i + 1 == HASH_STEPS => {
                // The toy's hash: its top bytes cleared, so it meets the
                // synthetic chain's difficulty.
                let mut r = keccak256(acc);
                r[24..].fill(0);
                S::HashDone(r)
            }
            S::Hash { commit, i, acc } => S::Hash { commit: *commit, i: i + 1, acc: keccak256(acc) },
            done => done.clone(),
        }
    }

    fn cache_state(key: &Hash) -> S {
        S::Cache { key: *key, i: 0, acc: keccak256(key) }
    }

    fn hash_state(cache: &CacheCommit, blob: &[u8]) -> S {
        S::Hash { commit: *cache, i: 0, acc: keccak256([&cache.root[..], &cache.programs, blob].concat()) }
    }

    /// The states of a run of `n` steps from `s`.
    fn trace(s: S, n: u64) -> Vec<S> {
        let mut out = vec![s];
        for _ in 0..n {
            let next = Toy::next(out.last().unwrap());
            out.push(next);
        }
        out
    }

    fn true_commit(key: &Hash) -> CacheCommit {
        match Toy::trace(Toy::cache_state(key), CACHE_STEPS).pop().unwrap() {
            S::CacheDone(c) => c,
            s => panic!("{s:?}"),
        }
    }

    fn true_r(cache: &CacheCommit, blob: &[u8]) -> Hash {
        match Toy::trace(Toy::hash_state(cache, blob), HASH_STEPS).pop().unwrap() {
            S::HashDone(r) => r,
            s => panic!("{s:?}"),
        }
    }
}

impl StepMachine for Toy {
    fn id(&self) -> Hash {
        keccak256(b"toy machine v1")
    }
    fn cache_start(&self, key: &Hash) -> Root {
        Toy::cache_state(key).root()
    }
    fn cache_end(&self, cache: &CacheCommit) -> Root {
        S::CacheDone(*cache).root()
    }
    fn hash_start(&self, cache: &CacheCommit, blob: &[u8]) -> Root {
        Toy::hash_state(cache, blob).root()
    }
    fn hash_end(&self, r: &Hash) -> Root {
        S::HashDone(*r).root()
    }
    fn step(&self, root: &Root, witness: &[u8]) -> Result<Root, Error> {
        if keccak256(witness) != *root {
            return Err(Error::BadWitness);
        }
        Ok(Toy::next(&S::decode(witness).ok_or(Error::BadWitness)?).root())
    }
}

/// The toy with a back door: a witness starting `0xff` names the next root.
struct Forgeable;

impl StepMachine for Forgeable {
    fn id(&self) -> Hash {
        keccak256(b"forgeable toy machine v1")
    }
    fn cache_start(&self, key: &Hash) -> Root {
        Toy.cache_start(key)
    }
    fn cache_end(&self, cache: &CacheCommit) -> Root {
        Toy.cache_end(cache)
    }
    fn hash_start(&self, cache: &CacheCommit, blob: &[u8]) -> Root {
        Toy.hash_start(cache, blob)
    }
    fn hash_end(&self, r: &Hash) -> Root {
        Toy.hash_end(r)
    }
    fn step(&self, root: &Root, witness: &[u8]) -> Result<Root, Error> {
        match witness {
            [0xff, rest @ ..] if rest.len() == 32 => Ok(rest.try_into().unwrap()),
            _ => Toy.step(root, witness),
        }
    }
}

// ---------------------------------------------------------------------------
// The harness.

const WINDOW: u64 = 1000;
const RESPONSE: u64 = 100;
const HEADER_BOND: u128 = 50;
const CACHE_BOND: u128 = 70;
const CHALLENGER_BOND: u128 = 30;

const RELAY: AccountId = [1; 32];
const RELAY2: AccountId = [2; 32];
const LIAR: AccountId = [3; 32];
const WATCHER: AccountId = [4; 32];
const WATCHER2: AccountId = [5; 32];
const SHILL: AccountId = [6; 32];

fn params(split: u32, machine: Hash) -> FraudProofParams {
    FraudProofParams {
        machine,
        challenge_window: WINDOW,
        response_window: RESPONSE,
        header_bond: HEADER_BOND,
        cache_bond: CACHE_BOND,
        challenger_bond: CHALLENGER_BOND,
        split,
    }
}

/// A header made here: what claims it, and what proves a transaction in it.
#[derive(Clone)]
struct Hdr {
    bytes: Vec<u8>,
    root: Hash,
    count: u64,
    hash: Hash,
    height: u64,
    timestamp: u64,
    blob: Vec<u8>,
    leaves: Vec<Hash>,
}

impl Hdr {
    fn prove(&self, tx: &Hash) -> InclusionProof {
        InclusionProof::from_leaves(self.bytes.clone(), &self.leaves, tx).unwrap()
    }
}

struct Net {
    att: Attestation,
    now: u64,
    nonce: u32,
    split: u32,
}

impl Net {
    fn with(sim: SimChain, split: u32, machine: Hash) -> Self {
        let now = sim.chain.tip().timestamp;
        let att = Attestation::from_chain(sim.chain, PowMode::FraudProof(params(split, machine)), 1, now);
        Net { att, now, nonce: 0, split }
    }

    fn new(split: u32) -> Self {
        Self::with(SimChain::new(), split, Toy.id())
    }

    fn tip(&self) -> HeaderEntry {
        *self.att.chain().tip()
    }

    fn entry(&self, h: &Hash) -> HeaderEntry {
        self.att.chain().get(h).copied().or_else(|| self.att.fraud().pending_block(h).map(|b| b.entry)).unwrap()
    }

    /// A header on `parent`, `dt` seconds after it, with `txs`.
    fn header_after(&mut self, parent: &Hash, dt: u64, txs: &[Hash]) -> Hdr {
        let p = self.entry(parent);
        self.nonce += 1;
        let bytes = BlockHeader {
            hardfork_version: 16,
            hardfork_signal: 16,
            timestamp: p.timestamp + dt,
            previous: p.hash,
            nonce: self.nonce,
        }
        .serialize();
        let mut leaves = vec![keccak256([&p.hash[..], &self.nonce.to_le_bytes()].concat())];
        leaves.extend_from_slice(txs);
        let root = merkle::root(&leaves).unwrap();
        let hashed = hash_block(&bytes, &root, leaves.len() as u64).unwrap();
        Hdr {
            bytes,
            root,
            count: leaves.len() as u64,
            hash: hashed.hash,
            height: p.height + 1,
            timestamp: p.timestamp + dt,
            blob: hashed.pow_blob,
            leaves,
        }
    }

    fn header_on(&mut self, parent: &Hash) -> Hdr {
        self.header_after(parent, 120, &[])
    }

    fn wait(&mut self, dt: u64) {
        self.now += dt;
    }

    /// The seed key of a block at `height` (in the synthetic checkpoint).
    fn key(height: u64) -> Hash {
        SimChain::checkpoint_hash(seed_height(height))
    }

    fn claim_cache(&mut self, who: &AccountId, key: &Hash, commit: &CacheCommit) -> ClaimId {
        self.att.claim_cache(who, key, commit, CACHE_STEPS, self.now).unwrap()
    }

    /// A true cache claim of the seed of blocks at `height`.
    fn true_cache(&mut self, height: u64) -> (ClaimId, CacheCommit) {
        let key = Net::key(height);
        let commit = Toy::true_commit(&key);
        (self.claim_cache(&RELAY, &key, &commit), commit)
    }

    fn claim(
        &mut self,
        who: &AccountId,
        h: &Hdr,
        r: Hash,
        cache: ClaimId,
        parent: Option<ClaimId>,
    ) -> Result<ClaimId, Error> {
        let work = HeaderWork { r, steps: HASH_STEPS, cache, parent };
        self.att.claim_header(who, &h.bytes, &h.root, h.count, &work, self.now)
    }

    /// A true claim of `h` from cache claim `cache` with commitments `commit`.
    fn claim_true(
        &mut self,
        who: &AccountId,
        h: &Hdr,
        cache: (ClaimId, CacheCommit),
        parent: Option<ClaimId>,
    ) -> ClaimId {
        self.claim(who, h, Toy::true_r(&cache.1, &h.blob), cache.0, parent).unwrap()
    }

    fn challenge(&mut self, who: &AccountId, claim: &ClaimId) -> DisputeId {
        self.att.challenge(who, claim, &Toy, self.now).unwrap()
    }

    fn dispute(&self, id: &DisputeId) -> Dispute {
        self.att.fraud().dispute(id).unwrap().clone()
    }

    /// Run the dispute `id` to its end: the claimant tells `story` (roots by
    /// step) and steps from the true states `states`; the challenger picks
    /// with `pick`. Returns the payouts and the bisection rounds.
    fn run(
        &mut self,
        id: &DisputeId,
        claimant: &AccountId,
        story: &[Root],
        states: &[S],
        pick: impl Fn(&Dispute, u64) -> u64,
    ) -> (Vec<Payout>, u32) {
        let mut rounds = 0;
        loop {
            let d = self.dispute(id);
            if d.hi - d.lo == 1 {
                let witness = states[d.lo as usize].encode();
                let out = self.att.one_step(claimant, id, &witness, &Toy, self.now).unwrap();
                return (out, rounds);
            }
            let parts = d.parts(self.split);
            let points = d.points(parts);
            let roots = points[1..parts as usize].iter().map(|&p| story[p as usize]).collect();
            self.wait(RESPONSE / 2);
            self.att.bisect(claimant, id, roots, self.now).unwrap();
            let d = self.dispute(id);
            let index = pick(&d, parts);
            self.wait(RESPONSE / 2);
            self.att.choose(&id.1, id, index, self.now).unwrap();
            rounds += 1;
        }
    }
}

fn roots(states: &[S]) -> Vec<Root> {
    states.iter().map(S::root).collect()
}

/// An honest challenger: the first part whose end root is not the truth.
fn honest(truth: Vec<Root>) -> impl Fn(&Dispute, u64) -> u64 {
    move |d, parts| {
        let points = d.points(parts);
        (0..parts)
            .find(|&j| {
                let end = if j + 1 == parts { d.hi_root } else { d.roots[j as usize] };
                end != truth[points[j as usize + 1] as usize]
            })
            .expect("a disputed range has a false end")
    }
}

/// The true run of `h`'s hash from `commit`, past its end.
fn hash_run(commit: &CacheCommit, h: &Hdr) -> Vec<S> {
    Toy::trace(Toy::hash_state(commit, &h.blob), HASH_STEPS + 8)
}

// ---------------------------------------------------------------------------
// The config.

/// Every fraud-proof parameter is in the config's hash, and `Unchecked`
/// hashes as it always did.
#[test]
fn the_config_hash_covers_the_fraud_proof_parameters() {
    let p = params(2, Toy.id());
    let att = Attestation::from_chain(SimChain::new().chain, PowMode::FraudProof(p), 1000, 0);
    let c = *att.config();
    let unchecked = AttestationConfig { pow: PowMode::Unchecked, ..c };
    assert_ne!(c.hash(), unchecked.hash());
    let variants = [
        FraudProofParams { machine: Forgeable.id(), ..p },
        FraudProofParams { challenge_window: WINDOW + 1, ..p },
        FraudProofParams { response_window: RESPONSE + 1, ..p },
        FraudProofParams { header_bond: HEADER_BOND + 1, ..p },
        FraudProofParams { cache_bond: CACHE_BOND + 1, ..p },
        FraudProofParams { challenger_bond: CHALLENGER_BOND + 1, ..p },
        FraudProofParams { split: 3, ..p },
    ];
    for v in variants {
        assert_ne!(AttestationConfig { pow: PowMode::FraudProof(v), ..c }.hash(), c.hash(), "{v:?}");
    }
    // The Unchecked encoding is unchanged: variant 0, nothing after it.
    assert_eq!(borsh::to_vec(&PowMode::Unchecked).unwrap(), vec![0]);
    // Amounts are decimal strings in JSON.
    let json = serde_json::to_string(&p).unwrap();
    assert!(json.contains("\"header_bond\":\"50\""), "{json}");
    assert_eq!(serde_json::from_str::<FraudProofParams>(&json).unwrap(), p);
}

/// Bad parameters are refused at the start; each mode takes its own
/// messages only.
#[test]
fn each_mode_takes_its_own_messages() {
    let sim = SimChain::new();
    let entries: Vec<_> = (0..735u64)
        .map(|i| zxmr_monero::chain::CheckpointEntry {
            height: 100 + i,
            hash: [i as u8; 32],
            timestamp: i,
            cumulative_difficulty: u128::from(i + 1),
        })
        .collect();
    for bad in [
        FraudProofParams { split: 1, ..params(2, Toy.id()) },
        FraudProofParams { challenge_window: 0, ..params(2, Toy.id()) },
        FraudProofParams { response_window: 0, ..params(2, Toy.id()) },
    ] {
        let start =
            Attestation::start(zxmr_monero::keys::Network::Mainnet, &entries, &[], 50, PowMode::FraudProof(bad), 1, 0);
        assert_eq!(start.err(), Some(Error::BadFraudProofParams));
    }
    // Unchecked takes no claims.
    let mut unchecked = Attestation::from_chain(sim.chain.clone(), PowMode::Unchecked, 1, 0);
    assert_eq!(unchecked.claim_cache(&RELAY, &[0; 32], &Toy::true_commit(&[0; 32]), 1, 0), Err(Error::WrongPowMode));
    assert_eq!(unchecked.finalize(&[0; 32], 0), Err(Error::WrongPowMode));
    // FraudProof takes no plain headers.
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    assert_eq!(net.att.submit_header(&h.bytes, &h.root, h.count, net.now), Err(Error::WrongPowMode));
}

// ---------------------------------------------------------------------------
// Claims that nobody disputes.

/// An honest header waits for its window and its cache claim, then joins
/// the chain; until then markets see nothing of it.
#[test]
fn an_honest_header_finalizes_after_its_window() {
    let mut net = Net::new(2);
    let start = net.tip();
    let stalls = net.att.stalls().clone();
    let tx = [9; 32];
    let h = net.header_after(&start.hash, 120, &[tx]);
    net.wait(10);
    let cache = net.true_cache(h.height);
    net.wait(10);
    let claim = net.claim_true(&RELAY, &h, cache, None);
    assert_eq!(net.att.fraud().pending_block(&h.hash).unwrap().claims, 1);

    // Pending: invisible to markets.
    assert_eq!(net.tip(), start);
    assert_eq!(net.att.block_status(&h.hash), BlockStatus::Unknown);
    assert_eq!(net.att.verify_inclusion(&tx, &h.prove(&tx)), Err(Error::UnknownBlock));
    assert_eq!(net.att.stalls(), &stalls);
    assert_eq!(net.att.finalize(&claim, net.now), Err(Error::NotFinalYet));

    // The header's window has run, but not its cache claim's.
    net.wait(WINDOW - 10);
    assert_eq!(net.att.finalize(&claim, net.now), Err(Error::NotFinalYet));
    assert_eq!(net.att.challenge(&WATCHER, &cache.0, &Toy, net.now), Err(Error::ChallengeWindowClosed));
    assert_eq!(net.att.finalize(&cache.0, net.now), Ok(vec![Payout { to: RELAY, amount: CACHE_BOND }]));
    assert_eq!(net.att.fraud().claim(&cache.0).unwrap().state, ClaimState::Final);
    assert_eq!(net.att.finalize(&cache.0, net.now), Err(Error::AlreadyFinal));
    // One unit short of the header's window.
    net.wait(9);
    assert_eq!(net.att.finalize(&claim, net.now), Err(Error::NotFinalYet));
    net.wait(1);
    assert_eq!(net.att.challenge(&WATCHER, &claim, &Toy, net.now), Err(Error::ChallengeWindowClosed));
    assert_eq!(net.att.finalize(&claim, net.now), Ok(vec![Payout { to: RELAY, amount: HEADER_BOND }]));

    // Final: the tip, evidence and the stall history.
    assert_eq!(net.tip().hash, h.hash);
    assert_eq!(net.att.block_status(&h.hash), BlockStatus::Main);
    assert_eq!(net.att.verify_inclusion(&tx, &h.prove(&tx)).unwrap().confirmations, 1);
    assert_eq!(net.att.stalls().advanced_at, net.now);
    assert!(net.att.fraud().pending_block(&h.hash).is_none());
    assert!(net.att.fraud().claim(&claim).is_none());
    // Claiming it again is pointless.
    let r = Toy::true_r(&cache.1, &h.blob);
    assert_eq!(net.claim(&RELAY2, &h, r, cache.0, None), Err(Error::AlreadyFinal));
}

/// A header whose window has run waits for its cache claim to be final.
#[test]
fn a_header_waits_for_its_cache_claim() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let claim = net.claim_true(&RELAY, &h, cache, None);
    // A dispute holds the cache claim back.
    let id = net.challenge(&WATCHER, &cache.0);
    net.wait(WINDOW);
    assert_eq!(net.att.finalize(&cache.0, net.now), Err(Error::NotFinalYet));
    assert_eq!(net.att.finalize(&claim, net.now), Err(Error::NotFinalYet));
    assert_eq!(net.tip().hash, tip);
    // The challenger gives up; the cache claim's window resumes where it
    // stopped, at the start.
    net.att.concede(&WATCHER, &id, net.now).unwrap();
    net.wait(WINDOW - 1);
    assert_eq!(net.att.finalize(&claim, net.now), Err(Error::NotFinalYet));
    net.wait(1);
    net.att.finalize(&cache.0, net.now).unwrap();
    net.att.finalize(&claim, net.now).unwrap();
    assert_eq!(net.tip().hash, h.hash);
}

/// A header's claim is checked as a submitted header is, and more: its `R`
/// meets the difficulty, its cache claim is of its seed, and it names a
/// pending parent's claim.
#[test]
fn header_claims_are_checked() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let r = Toy::true_r(&cache.1, &h.blob);
    // R above the target.
    assert_eq!(net.claim(&RELAY, &h, [0xff; 32], cache.0, None), Err(Error::BadProofOfWork));
    // A cache claim of another seed, or none.
    let other = net.claim_cache(&RELAY, &[7; 32], &Toy::true_commit(&[7; 32]));
    assert_eq!(net.claim(&RELAY, &h, r, other, None), Err(Error::BadCacheClaim));
    assert_eq!(net.claim(&RELAY, &h, r, [8; 32], None), Err(Error::BadCacheClaim));
    // Zero steps.
    let work = HeaderWork { r, steps: 0, cache: cache.0, parent: None };
    assert_eq!(net.att.claim_header(&RELAY, &h.bytes, &h.root, h.count, &work, net.now), Err(Error::ZeroSteps));
    // A header too far ahead of the clock, and one too early for the median.
    let ahead = net.header_after(&tip, 7200 + 120 + (net.now - net.tip().timestamp) + 1, &[]);
    assert_eq!(net.claim(&RELAY, &ahead, r, cache.0, None), Err(Error::TimestampTooLate));
    let early = BlockHeader { hardfork_version: 16, hardfork_signal: 16, timestamp: 1, previous: tip, nonce: 1 };
    let bytes = early.serialize();
    let root = merkle::root(&[[1; 32]]).unwrap();
    let work = HeaderWork { r, steps: HASH_STEPS, cache: cache.0, parent: None };
    assert_eq!(net.att.claim_header(&RELAY, &bytes, &root, 1, &work, net.now), Err(Error::TimestampTooEarly));
    // An unknown parent.
    let orphan = BlockHeader { hardfork_version: 16, hardfork_signal: 16, timestamp: 1, previous: [5; 32], nonce: 1 };
    let bytes = orphan.serialize();
    assert_eq!(net.att.claim_header(&RELAY, &bytes, &root, 1, &work, net.now), Err(Error::UnknownParent));

    // The true claim, and one claim per claimant and content.
    let a = net.claim(&RELAY, &h, r, cache.0, None).unwrap();
    assert_eq!(net.claim(&RELAY, &h, r, cache.0, None), Err(Error::ClaimExists));
    // A child must name a pending claim of its parent.
    let child = net.header_on(&h.hash);
    let rc = Toy::true_r(&cache.1, &child.blob);
    assert_eq!(net.claim(&RELAY, &child, rc, cache.0, None), Err(Error::BadParentClaim));
    assert_eq!(net.claim(&RELAY, &child, rc, cache.0, Some(cache.0)), Err(Error::BadParentClaim));
    net.claim(&RELAY, &child, rc, cache.0, Some(a)).unwrap();
}

/// Two claims of one block: the first to finish makes it final; the other
/// then just closes, its bond returned.
#[test]
fn a_block_claimed_twice_finalizes_once() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let a = net.claim_true(&RELAY, &h, cache, None);
    net.wait(5);
    let b = net.claim_true(&RELAY2, &h, cache, None);
    assert_eq!(net.att.fraud().pending_block(&h.hash).unwrap().claims, 2);
    net.wait(WINDOW);
    net.att.finalize(&cache.0, net.now).unwrap();
    net.att.finalize(&a, net.now).unwrap();
    assert_eq!(net.tip().hash, h.hash);
    // The block's record stays for the other claim.
    assert_eq!(net.att.fraud().pending_block(&h.hash).unwrap().claims, 1);
    let tip_before = net.tip();
    assert_eq!(net.att.finalize(&b, net.now), Ok(vec![Payout { to: RELAY2, amount: HEADER_BOND }]));
    assert_eq!(net.tip(), tip_before);
    assert!(net.att.fraud().pending_block(&h.hash).is_none());
}

// ---------------------------------------------------------------------------
// Disputes.

/// A header with a false `R` is caught by bisection down to one step: the
/// challenger takes the liar's bond, the claim and its descendants go, and a
/// true claim of the same block goes on.
#[test]
fn a_fake_header_is_rejected_with_its_descendants() {
    let mut net = Net::new(2);
    let start = net.tip();
    let h = net.header_on(&start.hash);
    let cache = net.true_cache(h.height);
    let run = hash_run(&cache.1, &h);
    let truth = roots(&run);
    // The liar claims the real block with a false R that meets the
    // difficulty, telling the truth all the way but at the end.
    let mut fake_r = Toy::true_r(&cache.1, &h.blob);
    fake_r[0] ^= 1;
    let fake = net.claim(&LIAR, &h, fake_r, cache.0, None).unwrap();
    let mut story = truth.clone();
    story[HASH_STEPS as usize] = Toy.hash_end(&fake_r);
    // An honest relay claims the same block, and the liar builds a branch
    // on its fake claim.
    let honest_claim = net.claim_true(&RELAY, &h, cache, None);
    let c1 = net.header_on(&h.hash);
    let c1_claim = net.claim_true(&LIAR, &c1, cache, Some(fake));
    let c2 = net.header_on(&c1.hash);
    let c2_claim = net.claim_true(&LIAR, &c2, cache, Some(c1_claim));
    // A relay's claim of c1 on the honest claim survives.
    let c1_honest = net.claim_true(&RELAY, &c1, cache, Some(honest_claim));

    net.wait(10);
    let id = net.challenge(&WATCHER, &fake);
    assert_eq!(id, (fake, WATCHER));
    let (payouts, rounds) = net.run(&id, &LIAR, &story, &run, honest(truth.clone()));
    assert_eq!(rounds, 6, "ceil(log2(50))");
    assert_eq!(payouts, vec![Payout { to: WATCHER, amount: CHALLENGER_BOND + HEADER_BOND }]);
    assert_eq!(net.att.fraud().closed(&fake), Some(&Closed::Rejected { winner: WATCHER }));
    assert!(net.att.fraud().claim(&fake).is_none());
    assert!(net.att.fraud().dispute(&id).is_none());

    // The descendants of the fake claim are dropped, their bonds to the
    // watcher; the claim relying on the true one is not droppable.
    assert_eq!(net.att.drop_claim(&c2_claim), Err(Error::NotDroppable));
    assert_eq!(net.att.drop_claim(&c1_claim), Ok(vec![Payout { to: WATCHER, amount: HEADER_BOND }]));
    assert_eq!(net.att.drop_claim(&c2_claim), Ok(vec![Payout { to: WATCHER, amount: HEADER_BOND }]));
    assert_eq!(net.att.fraud().closed(&c2_claim), Some(&Closed::Rejected { winner: WATCHER }));
    assert_eq!(net.att.drop_claim(&c1_honest), Err(Error::NotDroppable));
    assert_eq!(net.att.drop_claim(&c2_claim), Err(Error::UnknownClaim));
    assert!(net.att.fraud().pending_block(&c2.hash).is_none(), "the last claim takes the block");
    assert_eq!(net.att.fraud().pending_block(&c1.hash).unwrap().claims, 1);
    // Claims can no longer rely on the rejected one.
    let c2b = net.header_on(&c1.hash);
    let r = Toy::true_r(&cache.1, &c2b.blob);
    assert_eq!(net.claim(&LIAR, &c2b, r, cache.0, Some(fake)), Err(Error::BadParentClaim));

    // Nothing of it reached the chain; the true claims finalize.
    assert_eq!(net.tip(), start);
    net.wait(WINDOW);
    net.att.finalize(&cache.0, net.now).unwrap();
    assert_eq!(net.att.finalize(&c1_honest, net.now), Err(Error::NotFinalYet), "its parent first");
    net.att.finalize(&honest_claim, net.now).unwrap();
    net.att.finalize(&c1_honest, net.now).unwrap();
    assert_eq!(net.tip().hash, c1.hash);
}

/// A challenger who disputes an honest header loses its bond to the
/// claimant, whatever it picks.
#[test]
fn a_challenger_loses_on_an_honest_header() {
    for pick in [0u64, 1] {
        let mut net = Net::new(2);
        let tip = net.tip().hash;
        let h = net.header_on(&tip);
        let cache = net.true_cache(h.height);
        let run = hash_run(&cache.1, &h);
        let truth = roots(&run);
        let claim = net.claim_true(&RELAY, &h, cache, None);
        let id = net.challenge(&WATCHER, &claim);
        let (payouts, _) = net.run(&id, &RELAY, &truth, &run, |_, parts| pick.min(parts - 1));
        assert_eq!(payouts, vec![Payout { to: RELAY, amount: CHALLENGER_BOND }]);
        let c = net.att.fraud().claim(&claim).unwrap();
        assert_eq!((c.open, c.state), (0, ClaimState::Pending));
        // The claim goes on to finalize.
        net.wait(WINDOW);
        net.att.finalize(&cache.0, net.now).unwrap();
        net.att.finalize(&claim, net.now).unwrap();
        assert_eq!(net.tip().hash, h.hash);
    }
}

/// A claim of more steps than the run takes is true: a halted state steps
/// to itself. One of fewer is false.
#[test]
fn the_step_count_is_checked_through_the_halted_state() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let run = hash_run(&cache.1, &h);
    let truth = roots(&run);
    let r = Toy::true_r(&cache.1, &h.blob);
    for (steps, honest_wins) in [(HASH_STEPS + 5, true), (HASH_STEPS - 3, false)] {
        let work = HeaderWork { r, steps, cache: cache.0, parent: None };
        let claim = net.att.claim_header(&RELAY, &h.bytes, &h.root, h.count, &work, net.now).unwrap();
        let id = net.challenge(&WATCHER, &claim);
        let mut story = truth.clone();
        story[steps as usize] = Toy.hash_end(&r);
        // A challenger of the true claim can only pick a part; one of the
        // false claim picks the first false part.
        let pick = honest(truth.clone());
        let (payouts, _) = net.run(&id, &RELAY, &story, &run, |d, parts| if honest_wins { 0 } else { pick(d, parts) });
        let winner = if honest_wins { RELAY } else { WATCHER };
        assert_eq!(payouts[0].to, winner, "{steps} steps");
    }
}

/// Whoever lets a deadline pass loses; nobody can call it early, nor move
/// late or out of turn.
#[test]
fn a_missed_deadline_loses_the_dispute() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let truth = roots(&hash_run(&cache.1, &h));
    let r = Toy::true_r(&cache.1, &h.blob);

    // The claimant does not answer.
    let silent = net.claim(&LIAR, &h, r, cache.0, None).unwrap();
    let id = net.challenge(&WATCHER, &silent);
    net.wait(RESPONSE);
    assert_eq!(net.att.timeout(&id, net.now), Err(Error::DeadlineNotPassed));
    net.wait(1);
    assert_eq!(net.att.bisect(&LIAR, &id, vec![truth[25]], net.now), Err(Error::DeadlinePassed));
    assert_eq!(net.att.timeout(&id, net.now), Ok(vec![Payout { to: WATCHER, amount: CHALLENGER_BOND + HEADER_BOND }]));
    assert!(net.att.fraud().claim(&silent).is_none());

    // The challenger does not answer.
    let claim = net.claim_true(&RELAY, &h, cache, None);
    let id = net.challenge(&WATCHER, &claim);
    assert_eq!(net.att.choose(&WATCHER, &id, 0, net.now), Err(Error::NotYourMove));
    assert_eq!(net.att.bisect(&WATCHER, &id, vec![truth[25]], net.now), Err(Error::NotYourMove));
    assert_eq!(net.att.bisect(&RELAY, &id, vec![truth[25], truth[30]], net.now), Err(Error::BadMove));
    assert_eq!(net.att.one_step(&RELAY, &id, &[], &Toy, net.now), Err(Error::BadMove));
    net.att.bisect(&RELAY, &id, vec![truth[25]], net.now).unwrap();
    assert_eq!(net.att.choose(&WATCHER, &id, 2, net.now), Err(Error::BadMove));
    net.wait(RESPONSE + 1);
    assert_eq!(net.att.choose(&WATCHER, &id, 0, net.now), Err(Error::DeadlinePassed));
    assert_eq!(net.att.timeout(&id, net.now), Ok(vec![Payout { to: RELAY, amount: CHALLENGER_BOND }]));

    // The claimant does not give the last witness.
    let id = net.challenge(&WATCHER2, &claim);
    let run = hash_run(&cache.1, &h);
    loop {
        let d = net.dispute(&id);
        if d.hi - d.lo == 1 {
            break;
        }
        let parts = d.parts(2);
        let mid = d.points(parts)[1];
        net.att.bisect(&RELAY, &id, vec![truth[mid as usize]], net.now).unwrap();
        net.att.choose(&WATCHER2, &id, 0, net.now).unwrap();
    }
    let d = net.dispute(&id);
    // A witness that is not the agreed state's preimage is refused.
    assert_eq!(net.att.one_step(&RELAY, &id, &run[d.lo as usize + 1].encode(), &Toy, net.now), Err(Error::BadWitness));
    net.wait(RESPONSE + 1);
    let w = run[d.lo as usize].encode();
    assert_eq!(net.att.one_step(&RELAY, &id, &w, &Toy, net.now), Err(Error::DeadlinePassed));
    assert_eq!(net.att.timeout(&id, net.now), Ok(vec![Payout { to: WATCHER2, amount: CHALLENGER_BOND + HEADER_BOND }]));
}

/// Several disputes run on one claim: a challenger colluding with the liar
/// concedes, which pauses nothing for long; an honest one wins regardless,
/// and a third gets its bond back once the claim is gone.
#[test]
fn concurrent_disputes_beat_a_colluding_challenger() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let run = hash_run(&cache.1, &h);
    let truth = roots(&run);
    let fake_r = [0; 32];
    let fake = net.claim(&LIAR, &h, fake_r, cache.0, None).unwrap();
    let mut story = truth.clone();
    story[HASH_STEPS as usize] = Toy.hash_end(&fake_r);

    // The shill opens first, then the watchers.
    let shill = net.challenge(&SHILL, &fake);
    assert_eq!(net.att.challenge(&SHILL, &fake, &Toy, net.now), Err(Error::DisputeExists));
    let honest_id = net.challenge(&WATCHER, &fake);
    let third = net.challenge(&WATCHER2, &fake);
    assert_eq!(net.att.fraud().claim(&fake).unwrap().open, 3);
    // Outsiders cannot concede for either side.
    assert_eq!(net.att.concede(&RELAY, &shill, net.now), Err(Error::NotYourMove));
    // The shill concedes: the liar takes its bond, the claim stays paused.
    assert_eq!(net.att.concede(&SHILL, &shill, net.now), Ok(vec![Payout { to: LIAR, amount: CHALLENGER_BOND }]));
    assert_eq!(net.att.fraud().claim(&fake).unwrap().open, 2);
    assert_eq!(net.att.fraud().claim(&fake).unwrap().clock.running_since, None);
    // The honest watcher wins.
    assert_eq!(net.att.close_dispute(&third), Err(Error::DisputeLive));
    let (payouts, _) = net.run(&honest_id, &LIAR, &story, &run, honest(truth.clone()));
    assert_eq!(payouts, vec![Payout { to: WATCHER, amount: CHALLENGER_BOND + HEADER_BOND }]);
    // The third dispute closes with its bond returned; no move is possible.
    assert_eq!(net.att.bisect(&LIAR, &third, vec![truth[25]], net.now), Err(Error::UnknownClaim));
    assert_eq!(net.att.timeout(&third, net.now + 10 * RESPONSE), Err(Error::UnknownClaim));
    assert_eq!(net.att.close_dispute(&third), Ok(vec![Payout { to: WATCHER2, amount: CHALLENGER_BOND }]));
    assert_eq!(net.att.close_dispute(&third), Err(Error::UnknownDispute));
}

/// The liar may concede too: its claim is rejected at once.
#[test]
fn a_claimant_may_concede() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let fake = net.claim(&LIAR, &h, [0; 32], cache.0, None).unwrap();
    let id = net.challenge(&WATCHER, &fake);
    assert_eq!(
        net.att.concede(&LIAR, &id, net.now),
        Ok(vec![Payout { to: WATCHER, amount: CHALLENGER_BOND + HEADER_BOND }])
    );
    assert_eq!(net.att.fraud().closed(&fake), Some(&Closed::Rejected { winner: WATCHER }));
}

/// A dispute pauses the claim's window; when the claimant wins, the window
/// resumes where it stopped.
#[test]
fn the_window_pauses_and_resumes() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let run = hash_run(&cache.1, &h);
    let truth = roots(&run);
    let claim = net.claim_true(&RELAY, &h, cache, None);
    net.wait(400);
    let id = net.challenge(&WATCHER, &claim);
    // The dispute lasts well past the window.
    net.run(&id, &RELAY, &truth, &run, |_, _| 0);
    net.wait(2 * WINDOW);
    let resumed = net.now;
    let c = net.att.fraud().claim(&claim).unwrap();
    assert_eq!(c.clock.elapsed_at(resumed), 400 + 2 * WINDOW, "the clock runs since the win");
    // Rewind to the moment of the win to check the window precisely.
    let won_at = c.clock.running_since.unwrap();
    assert_eq!(c.clock.elapsed, 400);
    net.now = won_at;
    // A fresh challenge is still possible within what remains.
    net.wait(WINDOW - 400 - 1);
    let late = net.challenge(&WATCHER2, &claim);
    assert_eq!(net.att.concede(&WATCHER2, &late, net.now).unwrap()[0].to, RELAY);
    net.att.finalize(&cache.0, net.now).unwrap();
    assert_eq!(net.att.finalize(&claim, net.now), Err(Error::NotFinalYet));
    net.wait(1);
    assert_eq!(net.att.challenge(&SHILL, &claim, &Toy, net.now), Err(Error::ChallengeWindowClosed));
    assert_eq!(net.att.finalize(&claim, net.now), Ok(vec![Payout { to: RELAY, amount: HEADER_BOND }]));
}

/// A claim cannot finalize while a dispute on it is open, even past its
/// window.
#[test]
fn an_open_dispute_holds_the_claim() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let claim = net.claim_true(&RELAY, &h, cache, None);
    let id = net.challenge(&WATCHER, &claim);
    net.wait(10 * WINDOW);
    net.att.finalize(&cache.0, net.now).unwrap();
    assert_eq!(net.att.finalize(&claim, net.now), Err(Error::NotFinalYet));
    // Nobody moved: the claimant was to move, and loses.
    net.att.timeout(&id, net.now).unwrap();
    assert!(net.att.fraud().claim(&claim).is_none());
}

// ---------------------------------------------------------------------------
// Caches.

/// A false cache claim is caught like a header; the headers relying on it
/// are dropped, its winner taking their bonds, and no header can use it
/// after. Headers on a true cache claim of the same seed go on.
#[test]
fn a_rejected_cache_claim_takes_its_headers() {
    let mut net = Net::new(3);
    let start = net.tip();
    let h = net.header_on(&start.hash);
    let key = Net::key(h.height);
    let true_commit = Toy::true_commit(&key);
    let fake_commit = CacheCommit { root: [0xcc; 32], programs: true_commit.programs };
    let fake_cache = net.claim_cache(&LIAR, &key, &fake_commit);
    // The liar's header computes truly from its false cache: only the cache
    // claim is wrong.
    let on_fake = net.claim_true(&LIAR, &h, (fake_cache, fake_commit), None);
    let child = net.header_on(&h.hash);
    let child_on_fake = net.claim_true(&LIAR, &child, (fake_cache, fake_commit), Some(on_fake));
    // An honest relay claims the true cache and the same header.
    let true_cache = net.true_cache(h.height);
    let honest_claim = net.claim_true(&RELAY, &h, true_cache, None);

    let cache_run = Toy::trace(Toy::cache_state(&key), CACHE_STEPS + 4);
    let truth = roots(&cache_run);
    let mut story = truth.clone();
    story[CACHE_STEPS as usize] = Toy.cache_end(&fake_commit);
    let id = net.challenge(&WATCHER, &fake_cache);
    let (payouts, rounds) = net.run(&id, &LIAR, &story, &cache_run, honest(truth));
    assert_eq!(rounds, 4, "ceil(log3(37))");
    assert_eq!(payouts, vec![Payout { to: WATCHER, amount: CHALLENGER_BOND + CACHE_BOND }]);

    // The header on it can be neither challenged nor finalized: it is dropped.
    assert_eq!(net.att.challenge(&WATCHER2, &on_fake, &Toy, net.now), Err(Error::BadCacheClaim));
    net.wait(WINDOW);
    assert_eq!(net.att.finalize(&on_fake, net.now), Err(Error::BadCacheClaim));
    assert_eq!(net.att.drop_claim(&child_on_fake), Ok(vec![Payout { to: WATCHER, amount: HEADER_BOND }]));
    assert_eq!(net.att.drop_claim(&on_fake), Ok(vec![Payout { to: WATCHER, amount: HEADER_BOND }]));
    assert_eq!(net.att.drop_claim(&honest_claim), Err(Error::NotDroppable));
    assert_eq!(net.att.drop_claim(&true_cache.0), Err(Error::NotDroppable));
    // No new header may use it.
    let r = Toy::true_r(&fake_commit, &child.blob);
    assert_eq!(net.claim(&LIAR, &child, r, fake_cache, Some(honest_claim)), Err(Error::BadCacheClaim));
    // The true ones finalize.
    net.att.finalize(&true_cache.0, net.now).unwrap();
    net.att.finalize(&honest_claim, net.now).unwrap();
    assert_eq!(net.tip().hash, h.hash);
}

// ---------------------------------------------------------------------------
// What markets see.

/// Markets see final headers only: a heavier pending branch, pending
/// children of the tip and disputes move neither the tip, the
/// confirmations, the orphan status nor the stall history.
#[test]
fn markets_see_final_headers_only() {
    let mut net = Net::new(2);
    let base = net.tip();
    let tx = [3; 32];
    let a = net.header_after(&base.hash, 120, &[tx]);
    let cache = net.true_cache(a.height);
    let a_claim = net.claim_true(&RELAY, &a, cache, None);
    net.wait(WINDOW);
    net.att.finalize(&cache.0, net.now).unwrap();
    net.att.finalize(&a_claim, net.now).unwrap();
    let view = |net: &Net| {
        (
            *net.att.chain().tip(),
            net.att.verify_inclusion(&tx, &a.prove(&tx)),
            net.att.block_status(&a.hash),
            net.att.stalls().clone(),
            net.att.head(),
        )
    };
    let before = view(&net);
    assert_eq!(before.1.unwrap().confirmations, 1);

    // A pending branch from below `a`, heavier than the final chain, and
    // pending children of `a`.
    let mut parent = (base.hash, None);
    let mut branch = Vec::new();
    for _ in 0..4 {
        let h = net.header_on(&parent.0);
        let c = net.claim_true(&LIAR, &h, cache, parent.1);
        parent = (h.hash, Some(c));
        branch.push((h, c));
    }
    let tip_entry = net.att.fraud().pending_block(&parent.0).unwrap().entry;
    assert!(tip_entry.cumulative_difficulty > before.0.cumulative_difficulty);
    let child = net.header_on(&a.hash);
    let child_claim = net.claim_true(&RELAY, &child, cache, None);
    let _dispute = net.challenge(&WATCHER, &child_claim);
    net.wait(WINDOW / 2);
    assert_eq!(view(&net), before);
    for (h, _) in &branch {
        assert_eq!(net.att.block_status(&h.hash), BlockStatus::Unknown);
    }

    // Once the branch finalizes, it reorganises the final chain.
    net.wait(WINDOW);
    for (_, c) in &branch {
        net.att.finalize(c, net.now).unwrap();
    }
    assert_eq!(net.tip().hash, parent.0);
    assert_eq!(net.att.block_status(&a.hash), BlockStatus::Orphaned);
    assert_eq!(net.att.verify_inclusion(&tx, &a.prove(&tx)), Err(Error::NotInMainChain));
    assert_eq!(net.att.stalls().advanced_at, net.now);
}

/// Pending blocks hang from final blocks within the fork bound. A branch
/// that falls past it before it is final closes stale, its bonds returned,
/// as do claims relying on it; a final fork block pruned under a pending
/// child makes that child stale too.
#[test]
fn pending_branches_past_the_fork_bound_go_stale() {
    let depth = 3;
    let mut net = Net::with(SimChain::with_max_fork_depth(depth), 2, Toy.id());
    let base = net.tip();
    let cache = net.true_cache(base.height + 1);
    net.wait(WINDOW);
    net.att.finalize(&cache.0, net.now).unwrap();

    // A pending branch S from the base, and a final fork block F off it.
    let s1 = net.header_on(&base.hash);
    let s1_claim = net.claim_true(&LIAR, &s1, cache, None);
    let s2 = net.header_on(&s1.hash);
    let s2_claim = net.claim_true(&LIAR, &s2, cache, Some(s1_claim));
    let s3 = net.header_on(&s2.hash);
    let s3_claim = net.claim_true(&LIAR, &s3, cache, Some(s2_claim));
    let _hold = net.challenge(&WATCHER, &s3_claim);
    let f = net.header_after(&base.hash, 121, &[]);
    let f_claim = net.claim_true(&RELAY2, &f, cache, None);
    // The main chain grows from the base, one header per window, until the
    // base is past the bound.
    let mut tip = base.hash;
    let mut main_claims = Vec::new();
    for _ in 0..=depth {
        let h = net.header_after(&tip, 119, &[]);
        main_claims.push(net.claim_true(
            &RELAY,
            &h,
            cache,
            if tip == base.hash { None } else { main_claims.last().copied() },
        ));
        tip = h.hash;
    }
    net.wait(WINDOW);
    net.att.finalize(&f_claim, net.now).unwrap();
    assert_eq!(net.tip().hash, f.hash, "first final, first main");
    let f_child = net.header_on(&f.hash);
    let f_child_claim = net.claim_true(&RELAY2, &f_child, cache, None);
    for c in &main_claims {
        net.att.finalize(c, net.now).unwrap();
    }
    assert_eq!(net.tip().hash, tip);
    assert_eq!(net.att.block_status(&f.hash), BlockStatus::Orphaned);

    // No new pending block may hang from the base any more.
    let late = net.header_after(&base.hash, 200, &[]);
    let r = Toy::true_r(&cache.1, &late.blob);
    assert_eq!(net.claim(&RELAY, &late, r, cache.0, None), Err(Error::ForkTooDeep));

    // S1's window has run: it cannot join, so it closes stale, refunded.
    assert_eq!(net.att.finalize(&s1_claim, net.now), Ok(vec![Payout { to: LIAR, amount: HEADER_BOND }]));
    assert_eq!(net.att.fraud().closed(&s1_claim), Some(&Closed::Stale));
    assert_eq!(net.att.block_status(&s1.hash), BlockStatus::Unknown);
    // S2 may be dropped as stale at once, refunded; S3 only once its
    // dispute is over.
    assert_eq!(net.att.drop_claim(&s2_claim), Ok(vec![Payout { to: LIAR, amount: HEADER_BOND }]));
    assert_eq!(net.att.drop_claim(&s3_claim), Err(Error::NotDroppable));

    // F is past the bound: anyone prunes it, and its pending child goes stale.
    assert_eq!(net.att.prune_fork(&[f.hash]), Ok(1));
    net.wait(WINDOW);
    assert_eq!(net.att.finalize(&f_child_claim, net.now), Ok(vec![Payout { to: RELAY2, amount: HEADER_BOND }]));
    assert_eq!(net.att.fraud().closed(&f_child_claim), Some(&Closed::Stale));
    assert!(net.att.fraud().pending_block(&f_child.hash).is_none());
}

// ---------------------------------------------------------------------------
// Splits and machines.

/// A k-ary split narrows the range in fewer rounds, and degenerates to
/// fewer parts once the range is shorter than k.
#[test]
fn a_k_ary_split_takes_fewer_rounds() {
    for (split, expected) in [(2u32, 6u32), (3, 4), (4, 3), (8, 2), (64, 1)] {
        let mut net = Net::new(split);
        let tip = net.tip().hash;
        let h = net.header_on(&tip);
        let cache = net.true_cache(h.height);
        let run = hash_run(&cache.1, &h);
        let truth = roots(&run);
        // A liar, caught.
        let fake_r = [0; 32];
        let fake = net.claim(&LIAR, &h, fake_r, cache.0, None).unwrap();
        let mut story = truth.clone();
        story[HASH_STEPS as usize] = Toy.hash_end(&fake_r);
        let id = net.challenge(&WATCHER, &fake);
        let d = net.dispute(&id);
        let parts = d.parts(split);
        assert_eq!(parts, u64::from(split).min(HASH_STEPS));
        let (payouts, rounds) = net.run(&id, &LIAR, &story, &run, honest(truth.clone()));
        assert_eq!((rounds, payouts[0].to), (expected, WATCHER), "split {split}");
        // An honest claimant, challenged in the middle part each time.
        let honest_claim = net.claim_true(&RELAY, &h, cache, None);
        let id = net.challenge(&WATCHER, &honest_claim);
        let (payouts, rounds) = net.run(&id, &RELAY, &truth, &run, |_, parts| parts / 2);
        assert_eq!(payouts[0].to, RELAY, "split {split}");
        assert!(rounds <= expected + 1, "split {split}: {rounds}");
    }
    // The split points cover the range in increasing order.
    let d = Dispute {
        bond: 0,
        lo: 10,
        hi: 17,
        lo_root: [0; 32],
        hi_root: [0; 32],
        roots: vec![],
        turn: Party::Claimant,
        deadline: 0,
    };
    assert_eq!(d.parts(3), 3);
    assert_eq!(d.points(3), vec![10, 12, 14, 17]);
    assert_eq!(d.parts(100), 7);
    assert_eq!(d.points(7), (10..=17).collect::<Vec<_>>());
}

/// Disputes run on the machine the config names, and the attestation is
/// only as sound as that machine: a machine with a back door lets a liar win.
#[test]
fn disputes_run_on_the_named_machine() {
    let mut net = Net::new(2);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let fake = net.claim(&LIAR, &h, [0; 32], cache.0, None).unwrap();
    assert_eq!(net.att.challenge(&WATCHER, &fake, &Forgeable, net.now), Err(Error::WrongMachine));
    let id = net.challenge(&WATCHER, &fake);
    while net.dispute(&id).hi - net.dispute(&id).lo > 1 {
        let d = net.dispute(&id);
        let mid = d.points(2)[1];
        net.att.bisect(&LIAR, &id, vec![[mid as u8; 32]], net.now).unwrap();
        net.att.choose(&WATCHER, &id, 0, net.now).unwrap();
    }
    let d = net.dispute(&id);
    let forged = [&[0xff][..], &d.hi_root].concat();
    assert_eq!(net.att.one_step(&LIAR, &id, &forged, &Forgeable, net.now), Err(Error::WrongMachine));
    assert_eq!(net.att.one_step(&LIAR, &id, &forged, &Toy, net.now), Err(Error::BadWitness));

    // An attestation naming the forgeable machine is fooled.
    let mut net = Net::with(SimChain::new(), 2, Forgeable.id());
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let cache = net.true_cache(h.height);
    let fake = net.claim(&LIAR, &h, [0; 32], cache.0, None).unwrap();
    let id = net.att.challenge(&WATCHER, &fake, &Forgeable, net.now).unwrap();
    for _ in 0..6 {
        let d = net.dispute(&id);
        if d.hi - d.lo == 1 {
            break;
        }
        net.att.bisect(&LIAR, &id, vec![[1; 32]], net.now).unwrap();
        net.att.choose(&WATCHER, &id, 0, net.now).unwrap();
    }
    let d = net.dispute(&id);
    let forged = [&[0xff][..], &d.hi_root].concat();
    assert_eq!(net.att.one_step(&LIAR, &id, &forged, &Forgeable, net.now).unwrap()[0].to, LIAR);
}

// ---------------------------------------------------------------------------
// Seeds and stored state.

/// A pending block can be the seed block of the pending blocks 65 above
/// it: their seed is looked up through the pending branch.
#[test]
fn a_pending_block_seeds_its_descendants() {
    let mut sim = SimChain::new();
    let epoch = 3_002_368u64; // 1466 * 2048
    while sim.chain.tip().height < epoch - 3 {
        sim.mine(&[]);
    }
    let mut net = Net::with(sim, 2, Toy.id());
    let old = net.true_cache(epoch);
    net.wait(WINDOW);
    net.att.finalize(&old.0, net.now).unwrap();
    let mut parent = (net.tip().hash, None);
    let mut seed_block = [0; 32];
    let mut new_cache = None;
    let mut new_epoch_blocks = 0;
    // Pending blocks from below the epoch block to two blocks past the switch.
    while net.entry(&parent.0).height < epoch + SEEDHASH_EPOCH_BLOCKS / 32 + 2 {
        let h = net.header_on(&parent.0);
        net.now = net.now.max(h.timestamp);
        let cache = if seed_height(h.height) == epoch {
            // The new epoch: its seed is the pending block at `epoch`. A
            // cache claim of the old seed does not do.
            let r = Toy::true_r(&old.1, &h.blob);
            assert_eq!(net.claim(&RELAY, &h, r, old.0, parent.1), Err(Error::BadCacheClaim));
            new_epoch_blocks += 1;
            *new_cache.get_or_insert_with(|| {
                let commit = Toy::true_commit(&seed_block);
                (net.claim_cache(&RELAY, &seed_block, &commit), commit)
            })
        } else {
            old
        };
        let c = net.claim_true(&RELAY, &h, cache, parent.1);
        if h.height == epoch {
            seed_block = h.hash;
        }
        let seed = if seed_height(h.height) == epoch { seed_block } else { Net::key(h.height) };
        assert_eq!(net.att.fraud().pending_block(&h.hash).unwrap().seed, seed);
        parent = (h.hash, Some(c));
    }
    assert_eq!(new_epoch_blocks, 2);
}

/// The attestation as a program keeps it: its head, and each record under
/// its stored key.
struct Stored {
    head: AttestationHead,
    records: BTreeMap<StoredKey, Vec<u8>>,
}

impl Stored {
    fn of(att: &Attestation) -> Self {
        Stored { head: att.head(), records: att.records().into_iter().map(|(k, v)| (k, v.unwrap())).collect() }
    }

    /// Run `f` as a program would, on only the records it needs, strictly,
    /// and store the changes.
    fn run<T: PartialEq + std::fmt::Debug>(&mut self, mut f: impl FnMut(&mut Attestation) -> T) -> T {
        let records = &self.records;
        let head = self.head.clone();
        let (out, att, used) =
            run_loading(|| Attestation::partial(head.clone()), |k| Ok::<_, ()>(records.get(k).cloned()), &mut f)
                .unwrap();
        let mut strict = Attestation::partial(head.clone());
        for (k, v) in &used {
            strict.load(k, v.as_deref()).unwrap();
        }
        strict.make_strict();
        assert_eq!(f(&mut strict), out);
        let mut changes = Vec::new();
        att.changes(&mut changes);
        for (k, v) in changes {
            assert!(used.iter().any(|(u, _)| *u == k), "changed a record it was not given");
            match v {
                Some(v) => self.records.insert(k, v),
                None => self.records.remove(&k),
            };
        }
        self.head = att.head();
        out
    }
}

/// Claims, disputes and finalization run on only the records they need,
/// and leave the stored state as the in-memory one.
#[test]
fn a_program_runs_disputes_on_the_records_it_needs() {
    let mut net = Net::new(2);
    let mut stored = Stored::of(&net.att);
    let tip = net.tip().hash;
    let h = net.header_on(&tip);
    let key = Net::key(h.height);
    let commit = Toy::true_commit(&key);
    let run = hash_run(&commit, &h);
    let truth = roots(&run);
    let now = net.now;

    macro_rules! both {
        ($f:expr) => {{
            let f = $f;
            let a = f(&mut net.att);
            let b = stored.run(f);
            assert_eq!(a, b);
            assert_eq!(stored.head, net.att.head());
            assert_eq!(stored.records, Stored::of(&net.att).records);
            a
        }};
    }
    let cache = both!(|a: &mut Attestation| a.claim_cache(&RELAY, &key, &commit, CACHE_STEPS, now)).unwrap();
    let r = Toy::true_r(&commit, &h.blob);
    let fake_work = HeaderWork { r: [0; 32], steps: HASH_STEPS, cache, parent: None };
    let work = HeaderWork { r, steps: HASH_STEPS, cache, parent: None };
    let fake = both!(|a: &mut Attestation| a.claim_header(&LIAR, &h.bytes, &h.root, h.count, &fake_work, now)).unwrap();
    let claim = both!(|a: &mut Attestation| a.claim_header(&RELAY, &h.bytes, &h.root, h.count, &work, now)).unwrap();
    let id = both!(|a: &mut Attestation| a.challenge(&WATCHER, &fake, &Toy, now)).unwrap();
    let other = both!(|a: &mut Attestation| a.challenge(&WATCHER2, &fake, &Toy, now)).unwrap();
    let mut story = truth.clone();
    story[HASH_STEPS as usize] = Toy.hash_end(&[0; 32]);
    let pick = honest(truth.clone());
    loop {
        let d = net.dispute(&id);
        if d.hi - d.lo == 1 {
            let w = run[d.lo as usize].encode();
            let out = both!(|a: &mut Attestation| a.one_step(&LIAR, &id, &w, &Toy, now)).unwrap();
            assert_eq!(out[0].to, WATCHER);
            break;
        }
        let mid = d.points(2)[1];
        let roots = vec![story[mid as usize]];
        both!(|a: &mut Attestation| a.bisect(&LIAR, &id, roots.clone(), now)).unwrap();
        let index = pick(&net.dispute(&id), 2);
        both!(|a: &mut Attestation| a.choose(&WATCHER, &id, index, now)).unwrap();
    }
    both!(|a: &mut Attestation| a.close_dispute(&other)).unwrap();
    let later = now + WINDOW;
    both!(|a: &mut Attestation| a.finalize(&cache, later)).unwrap();
    both!(|a: &mut Attestation| a.finalize(&claim, later)).unwrap();
    assert_eq!(net.tip().hash, h.hash);
    assert!(stored.records.keys().all(|k| k[0] < 0x10));
}
