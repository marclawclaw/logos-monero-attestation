//! Optimistic headers with fraud proofs: how an attestation in
//! [`PowMode::FraudProof`] accepts headers without running RandomX (see
//! `docs/fraud-proofs.md`).
//!
//! RandomX is run off-chain as a deterministic [`StepMachine`] whose states
//! are committed by 32-byte [`Root`]s. Two kinds of [`WorkClaim`] are made,
//! each on a bond, by anyone:
//!
//! * a **cache claim** ([`Attestation::claim_cache`]): running the machine's
//!   cache part from a seed key for `steps` steps ends in the halted state
//!   carrying a [`CacheCommit`];
//! * a **header claim** ([`Attestation::claim_header`]): running the hash
//!   part of a header from a cache claim's commitments for `steps` steps
//!   ends in the halted state carrying `R`, the header's RandomX hash. The
//!   header passes every check a header passes in [`PowMode::Unchecked`],
//!   and `R` meets its difficulty.
//!
//! A claim is **pending** until its challenge window has run with no dispute
//! open; the window pauses while any dispute is open and resumes, not
//! restarts, after. Then anyone may finalize it ([`Attestation::finalize`]).
//! A header claim also waits for its cache claim and its parent block to be
//! final.
//!
//! # Pending and final
//!
//! The attestation's [`HeaderChain`] holds **final blocks only**. Its tip,
//! the confirmations it counts, the blocks it calls orphaned, its fork bound,
//! its retention and the stall history are exactly those of the chain of
//! final blocks, as in `Unchecked` mode; a pending block reads as
//! [`crate::chain::BlockStatus::Unknown`]. Pending blocks sit apart, in their
//! own tree hanging from final blocks ([`PendingBlock`], with the difficulty
//! window their children are checked against). Finalizing a header claim
//! submits the header to the chain, which checks it again (its proof of work
//! now settled by the claim) and moves the tip if it is now the heaviest.
//! A header whose branch has meanwhile fallen past the fork bound, or been
//! pruned, cannot join the chain: its claim closes **stale**, its bond
//! returned.
//!
//! Several claims may be made on one block, and several on one seed: a claim
//! is identified by its claimant and content ([`claim_id`]), so a false claim
//! on a real block never stands in the way of a true one.
//!
//! # Disputes
//!
//! Anyone challenges a pending claim on a bond ([`Attestation::challenge`]);
//! each challenger has a dispute of its own, so several run at once. A
//! dispute bisects the claimed run `[0, steps]`: its start root is computed
//! from the claim ([`StepMachine::cache_start`], [`StepMachine::hash_start`]),
//! its end root is the halted state the claim names. The claimant posts the
//! roots splitting the disputed range into `split` parts
//! ([`Attestation::bisect`]); the challenger picks the part whose start it
//! agrees with and whose end it does not ([`Attestation::choose`]); until the
//! range is one step, when the claimant gives the step's witness
//! ([`Attestation::one_step`]) and [`StepMachine::step`] decides. Every move
//! has a deadline, the response window after the last move; once it has
//! passed anyone may call [`Attestation::timeout`], and the party that was to
//! move loses. Either party may concede at any time.
//!
//! The winner takes the loser's bond. A claimant who wins goes on, its
//! window resumed once no dispute is open. A claimant who loses has its claim
//! **rejected**: its other disputes close with their bonds returned
//! ([`Attestation::close_dispute`]), and the claims that relied on it, header
//! claims naming it as parent or as cache, can be dropped by anyone
//! ([`Attestation::drop_claim`]), their bonds going to the challenger who
//! won.
//!
//! Bonds are amounts: the program running the attestation collects them
//! (a claim's from its claimant, a challenge's from its challenger, as the
//! config's [`FraudProofParams`] say) and pays out the [`Payout`]s the calls
//! return. Parties are opaque 32-byte account ids. Time is the `now` the
//! caller passes, in the attestation's clock units, as for the stall
//! history.

use alloc::{vec, vec::Vec};

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::{
    attestation::{Attestation, PowMode},
    block::hash_block,
    chain::{seed_height, HeaderChain, HeaderEntry, PowVerifier, Window, FUTURE_TIME_LIMIT, RANDOMX_HARD_FORK},
    difficulty::{check_pow, DIFFICULTY_BLOCKS_COUNT},
    store::{Misses, StoreError, StoredChange, Table},
    util::keccak256,
    Error, Hash,
};

/// The root committing to a step machine's state.
pub type Root = [u8; 32];
/// A party: an opaque account id.
pub type AccountId = [u8; 32];
/// A claim's id ([`claim_id`]).
pub type ClaimId = Hash;
/// A dispute's id: the claim and the challenger.
pub type DisputeId = (ClaimId, AccountId);

/// What a RandomX cache commits to: the Merkle root of its lines and a hash
/// of its superscalar programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct CacheCommit {
    /// The Merkle root of the cache's 64-byte lines.
    pub root: Root,
    /// The hash of its superscalar programs.
    pub programs: Hash,
}

/// RandomX in light mode as a deterministic step machine: what the
/// attestation needs of it to settle disputes. The watcher runs it in full;
/// the attestation computes start and end roots and checks single steps.
///
/// Besides the five functions the design names, it has an [`id`]: the
/// attestation refuses to run disputes with a machine other than the one its
/// config commits to ([`FraudProofParams::machine`]), so a guest built with
/// another machine version cannot settle a market's disputes by other rules.
///
/// [`id`]: StepMachine::id
pub trait StepMachine {
    /// The machine's id: a hash of its version and constants.
    fn id(&self) -> Hash;
    /// Root of the cache part's starting state for seed key `key`.
    fn cache_start(&self, key: &Hash) -> Root;
    /// Root of the halted state ending a cache part with these commitments.
    fn cache_end(&self, cache: &CacheCommit) -> Root;
    /// Root of the hash part's starting state for a header's hashing blob,
    /// from a cache.
    fn hash_start(&self, cache: &CacheCommit, blob: &[u8]) -> Root;
    /// Root of the halted state ending a hash part with result `r`.
    fn hash_end(&self, r: &Hash) -> Root;
    /// One step from the state committed by `root`, with the witness the
    /// claimant supplies; `Err` if the witness does not match `root`. A
    /// halted root steps to itself.
    fn step(&self, root: &Root, witness: &[u8]) -> Result<Root, Error>;
}

/// The parameters of an attestation in [`PowMode::FraudProof`], fixed with
/// its config and covered by its hash. Windows are in the attestation's
/// clock units ([`crate::attestation::AttestationConfig::second`] per
/// second); bonds in whatever the program pays them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct FraudProofParams {
    /// The [`StepMachine::id`] disputes run on.
    pub machine: Hash,
    /// How long a claim stays open to challenges, not counting the time a
    /// dispute on it is open.
    pub challenge_window: u64,
    /// How long a party has for each move of a dispute.
    pub response_window: u64,
    /// A header claimant's bond.
    #[serde(with = "amount")]
    pub header_bond: u128,
    /// A cache claimant's bond.
    #[serde(with = "amount")]
    pub cache_bond: u128,
    /// A challenger's bond.
    #[serde(with = "amount")]
    pub challenger_bond: u128,
    /// Parts each bisection move splits the disputed range into (at least
    /// 2): fewer rounds, bigger moves.
    pub split: u32,
}

impl FraudProofParams {
    /// Refuse a split below 2 or an empty window.
    pub fn validate(&self) -> Result<(), Error> {
        if self.split < 2 || self.challenge_window == 0 || self.response_window == 0 {
            return Err(Error::BadFraudProofParams);
        }
        Ok(())
    }
}

/// Table tags of the fraud-proof records, after the light client's
/// ([`crate::chain::tags`]) and below `0x10` with them.
pub mod tags {
    /// [`super::PendingBlock`]s, by block hash.
    pub const PENDING: u8 = 0x07;
    /// The difficulty window up to each pending block, by block hash.
    pub const PENDING_WINDOW: u8 = 0x08;
    /// [`super::WorkClaim`]s, by claim id.
    pub const CLAIM: u8 = 0x09;
    /// [`super::Closed`] markers of claims closed without becoming final, by
    /// claim id.
    pub const CLOSED: u8 = 0x0a;
    /// [`super::Dispute`]s, by dispute id.
    pub const DISPUTE: u8 = 0x0b;

    /// Whether `tag` is one of these.
    pub fn contains(tag: u8) -> bool {
        (PENDING..=DISPUTE).contains(&tag)
    }
}

/// A block with at least one header claim and not final when first claimed:
/// what its children are checked against, and what finalizing it submits to
/// the chain.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct PendingBlock {
    /// Its entry, as the chain would hold it.
    pub entry: HeaderEntry,
    /// The serialized header.
    pub header: Vec<u8>,
    /// The root of its transaction tree.
    pub tx_root: Hash,
    /// Its transaction count.
    pub tx_count: u64,
    /// Its RandomX seed hash.
    pub seed: Hash,
    /// Its difficulty, which its claims' `R` meets.
    pub difficulty: u128,
    /// Its claims not yet finalized or closed: the record goes with the last.
    pub claims: u32,
}

/// What a claim says a run of the step machine ends in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum Work {
    /// The cache part from seed key `key` ends with `commit`.
    Cache {
        /// The seed key (the seed block's hash).
        key: Hash,
        /// The cache's commitments.
        commit: CacheCommit,
    },
    /// The hash part of block `block` from cache claim `cache`'s commitments
    /// ends with `r`.
    Header {
        /// The block's hash.
        block: Hash,
        /// The claim of the parent block relied on, if the parent was pending
        /// when claimed.
        parent: Option<ClaimId>,
        /// The cache claim whose commitments the run starts from.
        cache: ClaimId,
        /// The RandomX hash.
        r: Hash,
    },
}

/// How a header claim names what it relies on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct HeaderWork {
    /// The header's RandomX hash.
    pub r: Hash,
    /// Steps the hash part takes.
    pub steps: u64,
    /// The cache claim of the header's seed whose commitments the hash part
    /// starts from.
    pub cache: ClaimId,
    /// If the parent block is pending, the pending claim of it this claim
    /// relies on (ignored if the parent is final).
    pub parent: Option<ClaimId>,
}

/// Where a claim stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum ClaimState {
    /// Open to challenges while its window runs.
    Pending,
    /// Final: a cache claim, kept for the headers of its seed. (A final
    /// header claim's record goes: its block is in the chain.)
    Final,
}

/// A claim's challenge window: time counted while no dispute on it is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct ChallengeClock {
    /// Time counted up to the last pause.
    pub elapsed: u64,
    /// When it last started counting; `None` while paused.
    pub running_since: Option<u64>,
}

impl ChallengeClock {
    fn start(now: u64) -> Self {
        ChallengeClock { elapsed: 0, running_since: Some(now) }
    }

    /// Time counted at `now`.
    pub fn elapsed_at(&self, now: u64) -> u64 {
        self.elapsed.saturating_add(self.running_since.map_or(0, |s| now.saturating_sub(s)))
    }

    fn pause(&mut self, now: u64) {
        self.elapsed = self.elapsed_at(now);
        self.running_since = None;
    }

    fn resume(&mut self, now: u64) {
        self.running_since = Some(now);
    }
}

/// A claim of a run of the step machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct WorkClaim {
    /// What the run ends in.
    pub work: Work,
    /// Steps the run takes.
    pub steps: u64,
    /// Who claimed it.
    pub claimant: AccountId,
    /// The claimant's bond.
    pub bond: u128,
    /// Its challenge window.
    pub clock: ChallengeClock,
    /// Disputes open on it.
    pub open: u32,
    /// Pending or final.
    pub state: ClaimState,
}

/// How a claim closed without becoming final: kept for good, so that claims
/// relying on it can be dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum Closed {
    /// Shown false, by a dispute it lost or as relying on a rejected claim:
    /// `winner`, the challenger who won, takes the bonds of claims dropped
    /// for relying on it.
    Rejected {
        /// The challenger who won.
        winner: AccountId,
    },
    /// Its block's branch fell past the fork bound or was pruned before it
    /// could join the chain. Nobody was shown wrong: its bond was returned.
    Stale,
}

/// A dispute's parties.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum Party {
    /// The claimant.
    Claimant,
    /// The challenger.
    Challenger,
}

/// A dispute on a claim: the range of steps still disputed.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Dispute {
    /// The challenger's bond.
    pub bond: u128,
    /// The disputed range's first step, whose root both agree on.
    pub lo: u64,
    /// The disputed range's last step, whose root the claimant claims and
    /// the challenger disputes.
    pub hi: u64,
    /// The root at `lo`.
    pub lo_root: Root,
    /// The root at `hi`.
    pub hi_root: Root,
    /// The claimant's roots splitting the range, once posted
    /// ([`Dispute::points`]), for the challenger to choose from.
    pub roots: Vec<Root>,
    /// Whose move it is.
    pub turn: Party,
    /// The last time the move may be made.
    pub deadline: u64,
}

impl Dispute {
    /// Parts the range splits into with split factor `split`.
    pub fn parts(&self, split: u32) -> u64 {
        (self.hi - self.lo).min(u64::from(split.max(2)))
    }

    /// The steps splitting the range into `parts` parts, from `lo` to `hi`
    /// inclusive: the claimant posts the roots of those strictly between.
    pub fn points(&self, parts: u64) -> Vec<u64> {
        let n = u128::from(self.hi - self.lo);
        (0..=parts).map(|j| self.lo + (n * u128::from(j) / u128::from(parts)) as u64).collect()
    }
}

/// An amount the program pays out of the bonds it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Payout {
    /// Who is paid.
    pub to: AccountId,
    /// How much.
    #[serde(with = "amount")]
    pub amount: u128,
}

/// A claim's id: Keccak-256 of a domain tag, the claimant, the claimed work
/// and the step count.
pub fn claim_id(claimant: &AccountId, work: &Work, steps: u64) -> ClaimId {
    let mut data = Vec::with_capacity(160);
    data.extend_from_slice(b"zXMR work claim v1");
    data.extend_from_slice(claimant);
    data.extend_from_slice(&borsh::to_vec(work).expect("encodes"));
    data.extend_from_slice(&steps.to_le_bytes());
    keccak256(&data)
}

/// Accepts the proof of work of a header whose claim became final: its
/// challenge window settled it.
struct Settled;

impl PowVerifier for Settled {
    fn verify(&self, _: &Hash, _: &[u8], _: u128) -> bool {
        true
    }
}

/// The fraud-proof state of an attestation: pending blocks, claims, closed
/// claims and disputes, in [`Table`]s loadable in part (see
/// [`crate::store`]). Empty outside [`PowMode::FraudProof`].
#[derive(Clone, Debug)]
pub struct FraudState {
    pending: Table<Hash, PendingBlock>,
    windows: Table<Hash, Window>,
    claims: Table<ClaimId, WorkClaim>,
    closed: Table<ClaimId, Closed>,
    disputes: Table<DisputeId, Dispute>,
}

impl FraudState {
    /// An empty, complete state.
    pub fn new() -> Self {
        FraudState {
            pending: Table::new(),
            windows: Table::new(),
            claims: Table::new(),
            closed: Table::new(),
            disputes: Table::new(),
        }
    }

    /// A state whose records are to be loaded.
    pub fn partial() -> Self {
        FraudState {
            pending: Table::partial(),
            windows: Table::partial(),
            claims: Table::partial(),
            closed: Table::partial(),
            disputes: Table::partial(),
        }
    }

    /// A pending block.
    pub fn pending_block(&self, hash: &Hash) -> Option<&PendingBlock> {
        self.pending.get(hash)
    }

    /// A pending claim, or a final cache claim.
    pub fn claim(&self, id: &ClaimId) -> Option<&WorkClaim> {
        self.claims.get(id)
    }

    /// How a claim closed, if it closed without becoming final.
    pub fn closed(&self, id: &ClaimId) -> Option<&Closed> {
        self.closed.get(id)
    }

    /// An open dispute.
    pub fn dispute(&self, id: &DisputeId) -> Option<&Dispute> {
        self.disputes.get(id)
    }

    pub(crate) fn records(&self, out: &mut Vec<StoredChange>) {
        self.pending.stored_records(tags::PENDING, out);
        self.windows.stored_records(tags::PENDING_WINDOW, out);
        self.claims.stored_records(tags::CLAIM, out);
        self.closed.stored_records(tags::CLOSED, out);
        self.disputes.stored_records(tags::DISPUTE, out);
    }

    pub(crate) fn settle(&mut self) {
        self.pending.settle();
        self.windows.settle();
        self.claims.settle();
        self.closed.settle();
        self.disputes.settle();
    }

    pub(crate) fn load(&mut self, tag: u8, key: &[u8], value: Option<&[u8]>) -> Result<(), StoreError> {
        match tag {
            tags::PENDING => self.pending.load_stored(key, value),
            tags::PENDING_WINDOW => self.windows.load_stored(key, value),
            tags::CLAIM => self.claims.load_stored(key, value),
            tags::CLOSED => self.closed.load_stored(key, value),
            tags::DISPUTE => self.disputes.load_stored(key, value),
            _ => Err(StoreError::UnknownTag),
        }
    }

    pub(crate) fn misses(&self, out: &mut Misses) {
        self.pending.stored_misses(tags::PENDING, out);
        self.windows.stored_misses(tags::PENDING_WINDOW, out);
        self.claims.stored_misses(tags::CLAIM, out);
        self.closed.stored_misses(tags::CLOSED, out);
        self.disputes.stored_misses(tags::DISPUTE, out);
    }

    pub(crate) fn make_strict(&mut self) {
        self.pending.make_strict(tags::PENDING);
        self.windows.make_strict(tags::PENDING_WINDOW);
        self.claims.make_strict(tags::CLAIM);
        self.closed.make_strict(tags::CLOSED);
        self.disputes.make_strict(tags::DISPUTE);
    }

    pub(crate) fn changes(&self, out: &mut Vec<StoredChange>) {
        self.pending.stored_changes(tags::PENDING, out);
        self.windows.stored_changes(tags::PENDING_WINDOW, out);
        self.claims.stored_changes(tags::CLAIM, out);
        self.closed.stored_changes(tags::CLOSED, out);
        self.disputes.stored_changes(tags::DISPUTE, out);
    }

    /// The seed hash of a block at `height` whose parent is the pending
    /// block `parent`.
    fn seed_for(&self, chain: &HeaderChain, height: u64, parent: &PendingBlock) -> Result<Hash, Error> {
        let sh = seed_height(height);
        if sh == seed_height(parent.entry.height) {
            return Ok(parent.seed);
        }
        // A new epoch's seed block, some 65 blocks down.
        let mut cur = parent.entry;
        loop {
            if cur.height == sh {
                return Ok(cur.hash);
            }
            if let Some(e) = chain.get(&cur.prev) {
                return chain.seed_for(height, e);
            }
            cur = self.pending.get(&cur.prev).ok_or(Error::UnknownSeed)?.entry;
        }
    }

    /// The parent claim a header claim on a child of `prev` relies on:
    /// none if `prev` is final, else `named`, which must be a pending claim
    /// of `prev`.
    fn parent_claim(&self, chain: &HeaderChain, prev: &Hash, named: Option<ClaimId>) -> Result<Option<ClaimId>, Error> {
        if chain.get(prev).is_some() {
            return Ok(None);
        }
        let id = named.ok_or(Error::BadParentClaim)?;
        match self.claims.get(&id) {
            Some(WorkClaim { work: Work::Header { block, .. }, state: ClaimState::Pending, .. }) if block == prev => {
                Ok(Some(id))
            }
            _ => Err(Error::BadParentClaim),
        }
    }

    /// Record a new pending claim.
    fn open_claim(
        &mut self,
        claimant: &AccountId,
        work: Work,
        steps: u64,
        bond: u128,
        now: u64,
    ) -> Result<ClaimId, Error> {
        if steps == 0 {
            return Err(Error::ZeroSteps);
        }
        let id = claim_id(claimant, &work, steps);
        if self.claims.contains_key(&id) || self.closed.contains_key(&id) {
            return Err(Error::ClaimExists);
        }
        self.claims.insert(
            id,
            WorkClaim {
                work,
                steps,
                claimant: *claimant,
                bond,
                clock: ChallengeClock::start(now),
                open: 0,
                state: ClaimState::Pending,
            },
        );
        Ok(id)
    }

    /// One claim of `block` fewer: the last takes the block's records.
    fn release_block(&mut self, block: &Hash) {
        let Some(mut b) = self.pending.get(block).cloned() else { return };
        b.claims = b.claims.saturating_sub(1);
        if b.claims == 0 {
            self.pending.remove(block);
            self.windows.remove(block);
        } else {
            self.pending.insert(*block, b);
        }
    }

    /// Close the pending claim `id` as `how`.
    fn close(&mut self, id: &ClaimId, claim: &WorkClaim, how: Closed) {
        self.claims.remove(id);
        self.closed.insert(*id, how);
        if let Work::Header { block, .. } = claim.work {
            self.release_block(&block);
        }
    }
}

impl Default for FraudState {
    fn default() -> Self {
        Self::new()
    }
}

impl Attestation {
    /// The fraud-proof parameters, if the attestation is in
    /// [`PowMode::FraudProof`].
    pub fn fraud_params(&self) -> Result<FraudProofParams, Error> {
        match self.config.pow {
            PowMode::FraudProof(p) => Ok(p),
            PowMode::Unchecked => Err(Error::WrongPowMode),
        }
    }

    /// Pending blocks, claims and disputes.
    pub fn fraud(&self) -> &FraudState {
        &self.fraud
    }

    fn machine_params(&self, machine: &impl StepMachine) -> Result<FraudProofParams, Error> {
        let p = self.fraud_params()?;
        if machine.id() != p.machine {
            return Err(Error::WrongMachine);
        }
        Ok(p)
    }

    /// Claim (anyone, on the config's cache bond) that running the cache part
    /// from seed key `key` for `steps` steps ends with `commit`, at clock
    /// time `now`. Returns the claim's id.
    pub fn claim_cache(
        &mut self,
        claimant: &AccountId,
        key: &Hash,
        commit: &CacheCommit,
        steps: u64,
        now: u64,
    ) -> Result<ClaimId, Error> {
        let p = self.fraud_params()?;
        self.fraud.open_claim(claimant, Work::Cache { key: *key, commit: *commit }, steps, p.cache_bond, now)
    }

    /// Claim (anyone, on the config's header bond) a header with its
    /// RandomX hash and the steps it takes from a cache claim, at clock time
    /// `now`. The header is checked as [`Attestation::submit_header`] checks
    /// one in `Unchecked` mode (links, timestamps, difficulty, transaction
    /// root, fork bound), its parent may be pending, `work.r` must meet its
    /// difficulty, and `work.cache` must be a pending or final cache claim of
    /// its seed. Returns the claim's id.
    pub fn claim_header(
        &mut self,
        claimant: &AccountId,
        header: &[u8],
        tx_root: &Hash,
        tx_count: u64,
        work: &HeaderWork,
        now: u64,
    ) -> Result<ClaimId, Error> {
        let p = self.fraud_params()?;
        let hashed = hash_block(header, tx_root, tx_count)?;
        let hash = hashed.hash;
        if self.chain.get(&hash).is_some() {
            return Err(Error::AlreadyFinal);
        }
        let prev = hashed.header.previous;
        let (block, window) = match self.fraud.pending.get(&hash) {
            Some(b) => (b.clone(), None),
            None => {
                if hashed.header.timestamp > (now / self.config.second).saturating_add(FUTURE_TIME_LIMIT) {
                    return Err(Error::TimestampTooLate);
                }
                if hashed.header.hardfork_version < RANDOMX_HARD_FORK {
                    return Err(Error::UnsupportedHardFork);
                }
                let (parent, window, seed) = match self.chain.get(&prev) {
                    Some(parent) => {
                        let window = self.chain.child_window(parent)?;
                        (*parent, window, self.chain.seed_for(parent.height + 1, parent)?)
                    }
                    None => {
                        let parent = self.fraud.pending.get(&prev).cloned().ok_or(Error::UnknownParent)?;
                        let window = self.fraud.windows.get(&prev).cloned().ok_or(Error::InsufficientHistory)?;
                        let seed = self.fraud.seed_for(&self.chain, parent.entry.height + 1, &parent)?;
                        (parent.entry, window, seed)
                    }
                };
                let difficulty = window.next_difficulty_for(hashed.header.timestamp)?;
                let entry = HeaderEntry {
                    hash,
                    prev,
                    height: parent.height + 1,
                    timestamp: hashed.header.timestamp,
                    cumulative_difficulty: parent
                        .cumulative_difficulty
                        .checked_add(difficulty)
                        .ok_or(Error::DifficultyOverflow)?,
                };
                let mut child = window;
                child.push(entry.timestamp, difficulty, DIFFICULTY_BLOCKS_COUNT)?;
                let block = PendingBlock {
                    entry,
                    header: header.to_vec(),
                    tx_root: *tx_root,
                    tx_count,
                    seed,
                    difficulty,
                    claims: 0,
                };
                (block, Some(child))
            }
        };
        let parent = self.fraud.parent_claim(&self.chain, &prev, work.parent)?;
        if !check_pow(&work.r, block.difficulty) {
            return Err(Error::BadProofOfWork);
        }
        match self.fraud.claims.get(&work.cache) {
            Some(WorkClaim { work: Work::Cache { key, .. }, .. }) if *key == block.seed => {}
            _ => return Err(Error::BadCacheClaim),
        }
        let claimed = Work::Header { block: hash, parent, cache: work.cache, r: work.r };
        let id = self.fraud.open_claim(claimant, claimed, work.steps, p.header_bond, now)?;
        if let Some(w) = window {
            self.fraud.windows.insert(hash, w);
        }
        self.fraud.pending.insert(hash, PendingBlock { claims: block.claims + 1, ..block });
        Ok(id)
    }

    /// Challenge (anyone, on the config's challenger bond) the pending claim
    /// `claim` while its window runs, at clock time `now`: a dispute of
    /// `challenger`'s own opens on the whole run, the claimant to move.
    /// Returns its id.
    pub fn challenge(
        &mut self,
        challenger: &AccountId,
        claim: &ClaimId,
        machine: &impl StepMachine,
        now: u64,
    ) -> Result<DisputeId, Error> {
        let p = self.machine_params(machine)?;
        let mut c = *self.fraud.claims.get(claim).ok_or(Error::UnknownClaim)?;
        if c.state != ClaimState::Pending || c.clock.elapsed_at(now) >= p.challenge_window {
            return Err(Error::ChallengeWindowClosed);
        }
        let id = (*claim, *challenger);
        if self.fraud.disputes.contains_key(&id) {
            return Err(Error::DisputeExists);
        }
        let (start, end) = match c.work {
            Work::Cache { key, commit } => (machine.cache_start(&key), machine.cache_end(&commit)),
            Work::Header { block, cache, r, .. } => {
                let commit = match self.fraud.claims.get(&cache) {
                    Some(WorkClaim { work: Work::Cache { commit, .. }, .. }) => *commit,
                    _ => return Err(Error::BadCacheClaim),
                };
                let b = self.fraud.pending.get(&block).ok_or(Error::UnknownBlock)?;
                let blob = hash_block(&b.header, &b.tx_root, b.tx_count)?.pow_blob;
                (machine.hash_start(&commit, &blob), machine.hash_end(&r))
            }
        };
        self.fraud.disputes.insert(
            id,
            Dispute {
                bond: p.challenger_bond,
                lo: 0,
                hi: c.steps,
                lo_root: start,
                hi_root: end,
                roots: Vec::new(),
                turn: Party::Claimant,
                deadline: now.saturating_add(p.response_window),
            },
        );
        if c.open == 0 {
            c.clock.pause(now);
        }
        c.open += 1;
        self.fraud.claims.insert(*claim, c);
        Ok(id)
    }

    /// The open dispute `id` on a pending claim, which `caller` is to move
    /// as `party` by `now`.
    fn move_of(&self, id: &DisputeId, caller: &AccountId, party: Party, now: u64) -> Result<Dispute, Error> {
        let d = self.fraud.disputes.get(id).cloned().ok_or(Error::UnknownDispute)?;
        let c = self.fraud.claims.get(&id.0).ok_or(Error::UnknownClaim)?;
        let mover = match party {
            Party::Claimant => &c.claimant,
            Party::Challenger => &id.1,
        };
        if d.turn != party || caller != mover {
            return Err(Error::NotYourMove);
        }
        if now > d.deadline {
            return Err(Error::DeadlinePassed);
        }
        Ok(d)
    }

    /// The claimant's move (`caller`, at clock time `now`): the roots at the
    /// steps strictly inside the disputed range that split it into the
    /// config's number of parts ([`Dispute::points`]).
    pub fn bisect(&mut self, caller: &AccountId, id: &DisputeId, roots: Vec<Root>, now: u64) -> Result<(), Error> {
        let p = self.fraud_params()?;
        let mut d = self.move_of(id, caller, Party::Claimant, now)?;
        let parts = d.parts(p.split);
        if d.hi - d.lo < 2 || roots.len() as u64 != parts - 1 {
            return Err(Error::BadMove);
        }
        d.roots = roots;
        d.turn = Party::Challenger;
        d.deadline = now.saturating_add(p.response_window);
        self.fraud.disputes.insert(*id, d);
        Ok(())
    }

    /// The challenger's move (`caller`, at clock time `now`): part `index`
    /// of the claimant's split, whose start root it agrees with and whose end
    /// root it disputes, becomes the disputed range.
    pub fn choose(&mut self, caller: &AccountId, id: &DisputeId, index: u64, now: u64) -> Result<(), Error> {
        let p = self.fraud_params()?;
        let mut d = self.move_of(id, caller, Party::Challenger, now)?;
        let parts = d.parts(p.split);
        if index >= parts {
            return Err(Error::BadMove);
        }
        let points = d.points(parts);
        let i = index as usize;
        let lo_root = if i == 0 { d.lo_root } else { d.roots[i - 1] };
        let hi_root = if i + 1 == parts as usize { d.hi_root } else { d.roots[i] };
        d.lo = points[i];
        d.hi = points[i + 1];
        d.lo_root = lo_root;
        d.hi_root = hi_root;
        d.roots = Vec::new();
        d.turn = Party::Claimant;
        d.deadline = now.saturating_add(p.response_window);
        self.fraud.disputes.insert(*id, d);
        Ok(())
    }

    /// The claimant's last move (`caller`, at clock time `now`), once the
    /// disputed range is one step: the witness of that step. If it steps the
    /// agreed root to the claimed one the claimant wins, else the
    /// challenger. A witness that does not match the agreed root is refused.
    pub fn one_step(
        &mut self,
        caller: &AccountId,
        id: &DisputeId,
        witness: &[u8],
        machine: &impl StepMachine,
        now: u64,
    ) -> Result<Vec<Payout>, Error> {
        self.machine_params(machine)?;
        let d = self.move_of(id, caller, Party::Claimant, now)?;
        if d.hi - d.lo != 1 {
            return Err(Error::BadMove);
        }
        let next = machine.step(&d.lo_root, witness)?;
        let winner = if next == d.hi_root { Party::Claimant } else { Party::Challenger };
        Ok(self.resolve(id, winner, now))
    }

    /// Give up the dispute `id` (either party, `caller`, at any time): the
    /// other party wins.
    pub fn concede(&mut self, caller: &AccountId, id: &DisputeId, now: u64) -> Result<Vec<Payout>, Error> {
        self.fraud_params()?;
        self.fraud.disputes.get(id).ok_or(Error::UnknownDispute)?;
        let c = self.fraud.claims.get(&id.0).ok_or(Error::UnknownClaim)?;
        let winner = if *caller == id.1 {
            Party::Claimant
        } else if *caller == c.claimant {
            Party::Challenger
        } else {
            return Err(Error::NotYourMove);
        };
        Ok(self.resolve(id, winner, now))
    }

    /// End the dispute `id` (anyone) once the party to move has let its
    /// deadline pass by clock time `now`: the other party wins.
    pub fn timeout(&mut self, id: &DisputeId, now: u64) -> Result<Vec<Payout>, Error> {
        self.fraud_params()?;
        let d = self.fraud.disputes.get(id).ok_or(Error::UnknownDispute)?;
        self.fraud.claims.get(&id.0).ok_or(Error::UnknownClaim)?;
        if now <= d.deadline {
            return Err(Error::DeadlineNotPassed);
        }
        let winner = match d.turn {
            Party::Claimant => Party::Challenger,
            Party::Challenger => Party::Claimant,
        };
        Ok(self.resolve(id, winner, now))
    }

    /// Close the dispute `id` (anyone) on a claim that closed meanwhile, by
    /// another dispute or a drop: the challenger's bond is returned.
    pub fn close_dispute(&mut self, id: &DisputeId) -> Result<Vec<Payout>, Error> {
        self.fraud_params()?;
        let d = self.fraud.disputes.get(id).cloned().ok_or(Error::UnknownDispute)?;
        if self.fraud.claims.contains_key(&id.0) {
            return Err(Error::DisputeLive);
        }
        self.fraud.disputes.remove(id);
        Ok(vec![Payout { to: id.1, amount: d.bond }])
    }

    /// End the open dispute `id`, on a pending claim, in `winner`'s favour.
    fn resolve(&mut self, id: &DisputeId, winner: Party, now: u64) -> Vec<Payout> {
        let d = self.fraud.disputes.remove(id).expect("an open dispute");
        let mut c = *self.fraud.claims.get(&id.0).expect("a pending claim");
        match winner {
            Party::Claimant => {
                c.open -= 1;
                if c.open == 0 {
                    c.clock.resume(now);
                }
                self.fraud.claims.insert(id.0, c);
                vec![Payout { to: c.claimant, amount: d.bond }]
            }
            Party::Challenger => {
                self.fraud.close(&id.0, &c, Closed::Rejected { winner: id.1 });
                vec![Payout { to: id.1, amount: d.bond.saturating_add(c.bond) }]
            }
        }
    }

    /// Make the pending claim `id` final (anyone), at clock time `now`, once
    /// its window has run with no dispute open, and for a header claim once
    /// its cache claim and its parent block are final. The claimant's bond
    /// is returned. A header joins the chain, which moves the tip if it is
    /// the heaviest (the stall history records it); if it can no longer join
    /// (its branch fell past the fork bound or was pruned), its claim closes
    /// stale. A claim of a block made final meanwhile by another claim just
    /// closes.
    pub fn finalize(&mut self, id: &ClaimId, now: u64) -> Result<Vec<Payout>, Error> {
        let p = self.fraud_params()?;
        let mut c = *self.fraud.claims.get(id).ok_or(Error::UnknownClaim)?;
        if c.state != ClaimState::Pending {
            return Err(Error::AlreadyFinal);
        }
        if c.open > 0 || c.clock.elapsed_at(now) < p.challenge_window {
            return Err(Error::NotFinalYet);
        }
        let refund = vec![Payout { to: c.claimant, amount: c.bond }];
        let Work::Header { block, parent, cache, .. } = c.work else {
            c.state = ClaimState::Final;
            self.fraud.claims.insert(*id, c);
            return Ok(refund);
        };
        match self.fraud.claims.get(&cache) {
            Some(WorkClaim { state: ClaimState::Final, .. }) => {}
            Some(_) => return Err(Error::NotFinalYet),
            None => return Err(Error::BadCacheClaim),
        }
        let b = self.fraud.pending.get(&block).cloned().ok_or(Error::UnknownBlock)?;
        // The parent is final, or was and has left the chain (pruned), or
        // never will be.
        let mut stale = if self.chain.get(&b.entry.prev).is_some() {
            false
        } else {
            match parent {
                // Final when claimed: pruned since.
                None => true,
                Some(pc) => match (self.fraud.claims.contains_key(&pc), self.fraud.closed.get(&pc)) {
                    // Pending, or rejected: wait, or drop.
                    (true, _) | (false, Some(Closed::Rejected { .. })) => return Err(Error::NotFinalYet),
                    // Stale, or final and pruned since.
                    (false, _) => true,
                },
            }
        };
        if !stale && self.chain.get(&block).is_none() {
            let before = self.tip_time();
            match self.chain.submit_header(&b.header, &b.tx_root, b.tx_count, &Settled) {
                Ok(_) => {
                    let after = self.tip_time();
                    self.stalls.advance(now, before, after);
                }
                Err(_) => stale = true,
            }
        }
        if stale {
            self.fraud.close(id, &c, Closed::Stale);
        } else {
            self.fraud.claims.remove(id);
            self.fraud.release_block(&block);
        }
        Ok(refund)
    }

    /// Drop (anyone) the pending header claim `id` whose cache claim was
    /// rejected, or whose parent claim was closed while its parent block is
    /// not final. Relying on a rejected claim, it is rejected too, and its
    /// bond goes to the challenger who won against the claim relied on
    /// (disputes open on it are closed with [`Attestation::close_dispute`]);
    /// relying on a stale one, it is stale too, once no dispute on it is
    /// open, and its bond is returned.
    pub fn drop_claim(&mut self, id: &ClaimId) -> Result<Vec<Payout>, Error> {
        self.fraud_params()?;
        let c = *self.fraud.claims.get(id).ok_or(Error::UnknownClaim)?;
        let Work::Header { block, parent, cache, .. } = c.work else {
            return Err(Error::NotDroppable);
        };
        let rejected_cache = match self.fraud.closed.get(&cache) {
            Some(r @ Closed::Rejected { .. }) => Some(*r),
            _ => None,
        };
        let prev = self.fraud.pending.get(&block).map(|b| b.entry.prev).ok_or(Error::UnknownBlock)?;
        let how = match (rejected_cache, parent) {
            (Some(r), _) => r,
            (None, Some(pc)) if self.chain.get(&prev).is_none() => {
                *self.fraud.closed.get(&pc).ok_or(Error::NotDroppable)?
            }
            _ => return Err(Error::NotDroppable),
        };
        let to = match how {
            Closed::Rejected { winner } => winner,
            Closed::Stale if c.open > 0 => return Err(Error::NotDroppable),
            Closed::Stale => c.claimant,
        };
        self.fraud.close(id, &c, how);
        Ok(vec![Payout { to, amount: c.bond }])
    }
}

/// A 128-bit amount in human-readable formats as a decimal string (JSON
/// numbers are doubles in most readers, and serde cannot buffer a `u128`
/// inside an internally tagged enum), as `zxmr-core` writes amounts.
mod amount {
    use alloc::string::ToString;
    use core::fmt;

    use serde::{de, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(amount: &u128, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&amount.to_string())
        } else {
            s.serialize_u128(*amount)
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        struct Amount;

        impl de::Visitor<'_> for Amount {
            type Value = u128;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an amount, as a decimal string or a number")
            }

            fn visit_str<E: de::Error>(self, s: &str) -> Result<u128, E> {
                s.parse().map_err(|_| E::invalid_value(de::Unexpected::Str(s), &self))
            }

            fn visit_u64<E: de::Error>(self, n: u64) -> Result<u128, E> {
                Ok(n.into())
            }

            fn visit_u128<E: de::Error>(self, n: u128) -> Result<u128, E> {
                Ok(n)
            }
        }

        if d.is_human_readable() {
            d.deserialize_any(Amount)
        } else {
            d.deserialize_u128(Amount)
        }
    }
}
