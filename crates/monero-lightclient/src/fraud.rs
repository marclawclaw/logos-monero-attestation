//! Optimistic headers with fraud proofs: how an attestation in
//! [`PowMode::FraudProof`] accepts headers without running RandomX (see
//! `docs/fraud-proofs.md`).
//!
//! RandomX is run off-chain as a deterministic [`StepMachine`] whose states
//! are committed by 32-byte [`Root`]s. Two kinds of [`WorkClaim`] are made,
//! by staked relayers:
//!
//! * a **cache claim** ([`Attestation::claim_cache`]): running the machine's
//!   cache part from a seed key for `steps` steps ends in the halted state
//!   carrying a [`CacheCommit`]. The claim stores the cache's superscalar
//!   programs, checked against the commitment
//!   ([`StepMachine::check_programs`]), for the one-step checks of the hash
//!   parts that read them;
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
//! # Relayer stakes
//!
//! A relayer claims only while it holds a stake ([`Attestation::stake`], the
//! config's [`FraudProofParams::stake`]). It may leave
//! ([`Attestation::unstake`]) and take the stake back
//! ([`Attestation::withdraw`]) once [`FraudProofParams::withdraw_delay`] has
//! passed and no claim of its is pending. A challenger who wins a dispute on
//! any of its claims **slashes** the whole stake: the challenger takes
//! `1 - burn` of it (and its bond back), the rest is burnt, and every pending
//! claim of the relayer is rejected, dropped one by one by anyone
//! ([`Attestation::drop_claim`]).
//!
//! # Pending and final
//!
//! The attestation's [`HeaderChain`] holds **final blocks only**. Its tip,
//! the confirmations it counts, the blocks it calls orphaned, its fork bound,
//! its retention and the stall history are exactly those of the chain of
//! final blocks, as in `Unchecked` mode; a pending block reads as
//! [`crate::chain::BlockStatus::Unknown`]. Pending blocks sit apart, in their
//! own tree hanging from final blocks ([`PendingBlock`], with the difficulty
//! window their children are checked against). A pending block keeps the
//! entry its claim computed (height, cumulative difficulty), and finalizing
//! a header claim adds that entry to the chain without checking the header
//! again: those checks depend only on the header and its ancestors. Only
//! what can have changed since is checked: that the parent is still in the
//! chain and within the fork bound. A header whose branch has meanwhile
//! fallen past the fork bound, or been pruned, cannot join the chain: its
//! claim closes **stale**, nothing slashed.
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
//! A claimant who wins takes the challenger's bond and goes on, its window
//! resumed once no dispute is open. A claimant who loses has its claim
//! **rejected** and its stake slashed: its other disputes close with their
//! bonds returned ([`Attestation::close_dispute`]), and the claims that
//! relied on it, header claims naming it as parent or as cache, are dropped
//! by anyone ([`Attestation::drop_claim`]), nobody slashed for them.
//!
//! # Relaying
//!
//! A relayer may claim several headers at once ([`Attestation::claim_headers`]),
//! each a child of the one before it or of any block, exactly as one claim
//! each would; a claim's id does not depend on the batch, so a header's
//! parent claim can be named before it is made. Anyone may finalize several
//! claims at once ([`Attestation::finalize_all`]).
//!
//! A pending block's record of the difficulty window its children are
//! checked against ([`PendingWindow`]) holds only what changed: the blocks
//! pushed onto the window of an earlier block, a final one or one whose
//! window is kept whole, every [`MAX_WINDOW_DELTA`] blocks. Finalizing reads
//! no window of the pending block: a block joining the main chain extends
//! the main window, and one joining a fork takes its window from its parent
//! in the chain.
//!
//! Each relayer's stake record counts the header claims it made and those
//! whose finalizing added their block to the chain ([`Stake`]), and names
//! the account it says it relays for, if any ([`Attestation::set_acts_for`]):
//! another program (a bridge, say) can link its own records to relayers by
//! it, a link counting only when both sides name each other. Finalizing a
//! header says who relayed it ([`Finalized`]).
//!
//! Amounts are paid by the program running the attestation: it collects a
//! stake ([`Attestation::stake`]) and a challenger's bond
//! ([`Attestation::challenge`]) as the config's [`FraudProofParams`] say,
//! and makes the [`Settlement`]s the other calls return: payouts and an
//! amount to burn. Parties are opaque 32-byte account ids. Time is the `now`
//! the caller passes, in the attestation's clock units, as for the stall
//! history.

use alloc::{vec, vec::Vec};

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::{
    attestation::{Attestation, PowMode},
    block::hash_block,
    chain::{seed_height, HeaderChain, HeaderEntry, Window, FUTURE_TIME_LIMIT, RANDOMX_HARD_FORK},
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

/// The most parts a bisection move may split a range into: a move carries
/// `split - 1` roots, 32 KB at this bound.
pub const MAX_SPLIT: u32 = 1024;
/// Basis points: [`FraudProofParams::burn_bps`] of a slashed stake is burnt.
pub const BPS: u16 = 10_000;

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
/// Besides the functions the design names, it has an [`id`]: the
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
    /// Check the programs a cache claim stores (in the machine's encoding)
    /// against the claim's commitments: `Err` if they are not the programs
    /// `cache.programs` commits to, or not programs a run can produce.
    fn check_programs(&self, cache: &CacheCommit, programs: &[u8]) -> Result<(), Error>;
    /// One step from the state committed by `root`, with the witness the
    /// claimant supplies; `Err` if the witness does not match `root`. A
    /// halted root steps to itself. In a hash part, `programs` gives the
    /// programs stored with the cache claim the run starts from (`None` in a
    /// cache part): the machine asks for them only for a step that reads
    /// them, so the record is loaded only then. They were checked
    /// ([`StepMachine::check_programs`]) when stored.
    fn step<'p>(&self, root: &Root, witness: &[u8], programs: &dyn Fn() -> Option<&'p [u8]>) -> Result<Root, Error>;
}

/// What one step's witness gives, checked away from the attestation: the
/// root it steps from to the root it steps to, on machine `machine`, and the
/// cache commitments whose programs the step was given, if any.
///
/// The attestation program checks it on an actor other than its root (the
/// caller's private actor, in a privacy-preserving transaction, where the
/// check's cycles are proven by the caller rather than metered by the
/// sequencer) and sends it to its root, which takes a verdict only from an
/// actor of its own program and settles the dispute with
/// [`Attestation::one_step_verdict`]. A verdict is a pure function of the
/// witness: it names no dispute, so the root checks that it steps from the
/// dispute's agreed root and that its programs are the claim's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct StepVerdict {
    /// The [`StepMachine::id`] that ran the step.
    pub machine: Hash,
    /// The root stepped from.
    pub from: Root,
    /// The root stepped to.
    pub to: Root,
    /// The cache commitments the step's programs were checked against, if it
    /// was given programs.
    pub cache: Option<CacheCommit>,
}

impl StepVerdict {
    /// Run one step of `machine` from `from` with `witness`, as
    /// [`Attestation::one_step`] does, giving it `programs` (checked against
    /// the cache commitments first, as [`Attestation::claim_cache`] checks
    /// what it stores). `Err` if the programs or the witness are refused.
    pub fn check(
        machine: &impl StepMachine,
        from: &Root,
        witness: &[u8],
        programs: Option<(&CacheCommit, &[u8])>,
    ) -> Result<StepVerdict, Error> {
        if let Some((cache, p)) = programs {
            machine.check_programs(cache, p)?;
        }
        let stored = || programs.map(|(_, p)| p);
        let to = machine.step(from, witness, &stored)?;
        Ok(StepVerdict { machine: machine.id(), from: *from, to, cache: programs.map(|(c, _)| *c) })
    }
}

/// The parameters of an attestation in [`PowMode::FraudProof`], fixed with
/// its config and covered by its hash. Windows are in the attestation's
/// clock units ([`crate::attestation::AttestationConfig::second`] per
/// second); amounts in what the program pays in (LEZ's native token).
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct FraudProofParams {
    /// The [`StepMachine::id`] disputes run on.
    pub machine: Hash,
    /// How long a claim stays open to challenges, not counting the time a
    /// dispute on it is open.
    pub challenge_window: u64,
    /// How long a party has for each move of a dispute.
    pub response_window: u64,
    /// A relayer's stake, which lets it claim headers and caches.
    #[serde(with = "amount")]
    pub stake: u128,
    /// The share of a slashed stake that is burnt, in basis points (at most
    /// [`BPS`]); the challenger who won takes the rest.
    pub burn_bps: u16,
    /// How long after unstaking a relayer may withdraw its stake (also only
    /// with no claim of its pending).
    pub withdraw_delay: u64,
    /// A challenger's bond.
    #[serde(with = "amount")]
    pub challenger_bond: u128,
    /// Parts each bisection move splits the disputed range into (2 to
    /// [`MAX_SPLIT`]): fewer rounds, bigger moves.
    pub split: u32,
}

impl FraudProofParams {
    /// Refuse a split out of range, an empty window, or a burnt share above
    /// the whole.
    pub fn validate(&self) -> Result<(), Error> {
        if !(2..=MAX_SPLIT).contains(&self.split)
            || self.challenge_window == 0
            || self.response_window == 0
            || self.burn_bps > BPS
        {
            return Err(Error::BadFraudProofParams);
        }
        Ok(())
    }

    /// The part of a slashed stake of `amount` that is burnt.
    pub fn burnt(&self, amount: u128) -> u128 {
        let bps = u128::from(self.burn_bps.min(BPS));
        let whole = u128::from(BPS);
        amount / whole * bps + amount % whole * bps / whole
    }
}

/// Table tags of the fraud-proof records, after the light client's
/// ([`crate::chain::tags`]) and below `0x10` with them.
pub mod tags {
    /// [`super::PendingBlock`]s, by block hash.
    pub const PENDING: u8 = 0x07;
    /// The difficulty window up to each pending block
    /// ([`super::PendingWindow`]), by block hash.
    pub const PENDING_WINDOW: u8 = 0x08;
    /// [`super::WorkClaim`]s, by claim id.
    pub const CLAIM: u8 = 0x09;
    /// [`super::Closed`] markers of claims closed without becoming final, by
    /// claim id.
    pub const CLOSED: u8 = 0x0a;
    /// [`super::Dispute`]s, by dispute id.
    pub const DISPUTE: u8 = 0x0b;
    /// [`super::Stake`]s, by relayer.
    pub const STAKE: u8 = 0x0c;
    /// The superscalar programs a cache claim stores, by claim id.
    pub const PROGRAMS: u8 = 0x0d;
    /// The pending claims at each height ([`super::FraudState::claims_at`]):
    /// header claims at their block's height, cache claims at
    /// [`super::CACHE_CLAIMS`]. Watchers read it to find claims to check.
    pub const CLAIMS_AT: u8 = 0x0e;
    /// The challengers of each claim with open disputes
    /// ([`super::FraudState::challengers`]), by claim id: a claimant reads it
    /// to find the disputes it must answer.
    pub const CHALLENGERS: u8 = 0x0f;

    /// Whether `tag` is one of these.
    pub fn contains(tag: u8) -> bool {
        (PENDING..=CHALLENGERS).contains(&tag)
    }
}

/// The [`tags::CLAIMS_AT`] slot of pending cache claims (header claims are
/// at their block's height).
pub const CACHE_CLAIMS: u64 = u64::MAX;

/// A block with at least one header claim and not final when first claimed:
/// what its children are checked against, and what finalizing it adds to
/// the chain.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct PendingBlock {
    /// Its entry, as the chain would hold it, computed when first claimed.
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

/// What a cache claim says: the cache part from seed key `key` takes
/// `steps` steps and ends with `commit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct CacheWork {
    /// The seed key (the seed block's hash).
    pub key: Hash,
    /// The cache's commitments.
    pub commit: CacheCommit,
    /// Steps the cache part takes.
    pub steps: u64,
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
    /// The staked relayer who claimed it.
    pub claimant: AccountId,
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
    /// Shown false by a dispute it lost, made by a relayer slashed since, or
    /// relying on a rejected claim.
    Rejected,
    /// Its block's branch fell past the fork bound or was pruned before it
    /// could join the chain. Nobody was shown wrong.
    Stale,
}

/// Where a relayer's stake stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum StakeStatus {
    /// It may claim.
    Active,
    /// It unstaked at `since`: no new claims; it may withdraw once the
    /// delay has passed and no claim of its is pending.
    Leaving {
        /// When it unstaked.
        since: u64,
    },
    /// A dispute on one of its claims was lost: the stake is gone and every
    /// pending claim of the relayer is to be dropped. The record stays, so
    /// the account cannot stake again.
    Slashed,
}

/// A relayer's stake, and what it relayed while staked. The record goes
/// when the stake is withdrawn, its counts with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Stake {
    /// What the program holds for it (0 once slashed).
    #[serde(with = "amount")]
    pub amount: u128,
    /// Its claims still pending (not final, not closed).
    pub pending: u32,
    /// Active, leaving or slashed.
    pub status: StakeStatus,
    /// The account it says it relays for ([`Attestation::set_acts_for`]):
    /// opaque here, for other programs to match against their own records.
    pub acts_for: Option<AccountId>,
    /// Header claims it made.
    pub claimed: u64,
    /// Header claims of its whose finalizing added their block to the chain
    /// (a claim finalized after another claim's had added the block does
    /// not count).
    pub finalized: u64,
}

impl Stake {
    fn new(amount: u128) -> Self {
        Stake { amount, pending: 0, status: StakeStatus::Active, acts_for: None, claimed: 0, finalized: 0 }
    }
}

/// The difficulty window up to a pending block, as its record keeps it.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum PendingWindow {
    /// The whole window.
    Full(Window),
    /// The window up to `base` with `pushed` pushed onto it, oldest first,
    /// the last the block itself. `base` is a block that was final when the
    /// delta started, or a pending block whose record is [`PendingWindow::Full`].
    Delta {
        /// The block whose window the delta extends.
        base: Hash,
        /// The blocks after it, up to this one.
        pushed: Vec<Pushed>,
    },
}

/// A block pushed onto a difficulty window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Pushed {
    /// The block.
    pub hash: Hash,
    /// Its timestamp.
    pub timestamp: u64,
    /// Its own difficulty.
    pub difficulty: u64,
}

/// The most blocks a [`PendingWindow::Delta`] holds: the next block keeps
/// its window whole.
pub const MAX_WINDOW_DELTA: usize = 16;

/// A header for [`Attestation::claim_headers`]: what
/// [`Attestation::claim_header`] takes.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct ClaimedHeader {
    /// The serialized header.
    pub header: Vec<u8>,
    /// The root of its transaction tree.
    pub tx_root: Hash,
    /// Its transaction count, coinbase included.
    pub tx_count: u64,
    /// `R`, the hash part's steps, the cache claim and the parent's claim.
    pub work: HeaderWork,
}

/// A header claim's finalizing that added its block to the chain: who
/// relayed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct HeaderFinalized {
    /// The claim.
    pub claim: ClaimId,
    /// The block.
    pub block: Hash,
    /// Its height.
    pub height: u64,
    /// The claimant.
    pub relayer: AccountId,
    /// The account the claimant said it relays for, when finalized.
    pub acts_for: Option<AccountId>,
}

/// What finalizing a claim did ([`Attestation::finalize`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum Finalized {
    /// A cache claim became final.
    Cache,
    /// A header claim's block joined the chain.
    Header(HeaderFinalized),
    /// A header claim's block was already final, by another claim: the
    /// claim is done, nobody's count moves.
    Already,
    /// A header claim's block can no longer join the chain: it closed
    /// stale.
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

/// An amount the program pays out of what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Payout {
    /// Who is paid.
    pub to: AccountId,
    /// How much.
    #[serde(with = "amount")]
    pub amount: u128,
}

/// What a call settles: amounts to pay out of what the program holds, and
/// an amount to burn (to move where nothing can spend it).
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct Settlement {
    /// The payouts.
    pub payouts: Vec<Payout>,
    /// The amount burnt.
    #[serde(with = "amount")]
    pub burnt: u128,
}

impl Settlement {
    /// One payout, nothing burnt.
    pub fn pay(to: AccountId, amount: u128) -> Self {
        Settlement { payouts: vec![Payout { to, amount }], burnt: 0 }
    }

    /// What leaves the program's holdings.
    pub fn total(&self) -> u128 {
        self.payouts.iter().fold(self.burnt, |t, p| t.saturating_add(p.amount))
    }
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

/// The fraud-proof state of an attestation: pending blocks, claims, closed
/// claims, disputes, stakes and cache claims' programs, in [`Table`]s
/// loadable in part (see [`crate::store`]). Empty outside
/// [`PowMode::FraudProof`].
#[derive(Clone, Debug)]
pub struct FraudState {
    pending: Table<Hash, PendingBlock>,
    windows: Table<Hash, PendingWindow>,
    claims: Table<ClaimId, WorkClaim>,
    closed: Table<ClaimId, Closed>,
    disputes: Table<DisputeId, Dispute>,
    stakes: Table<AccountId, Stake>,
    programs: Table<ClaimId, Vec<u8>>,
    claims_at: Table<u64, Vec<ClaimId>>,
    challengers: Table<ClaimId, Vec<AccountId>>,
    /// The window up to the block last claimed, kept in memory only: its
    /// child, next in a batch, starts from it.
    last_window: Option<(Hash, Window)>,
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
            stakes: Table::new(),
            programs: Table::new(),
            claims_at: Table::new(),
            challengers: Table::new(),
            last_window: None,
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
            stakes: Table::partial(),
            programs: Table::partial(),
            claims_at: Table::partial(),
            challengers: Table::partial(),
            last_window: None,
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

    /// A relayer's stake.
    pub fn stake(&self, relayer: &AccountId) -> Option<&Stake> {
        self.stakes.get(relayer)
    }

    /// A pending block's record of its difficulty window.
    pub fn pending_window(&self, hash: &Hash) -> Option<&PendingWindow> {
        self.windows.get(hash)
    }

    /// The programs a pending or final cache claim stores.
    pub fn programs(&self, cache_claim: &ClaimId) -> Option<&[u8]> {
        self.programs.get(cache_claim).map(Vec::as_slice)
    }

    /// The pending claims at `height`: header claims of blocks at that
    /// height, or at [`CACHE_CLAIMS`] the cache claims, in the order made.
    pub fn claims_at(&self, height: u64) -> &[ClaimId] {
        self.claims_at.get(&height).map_or(&[], Vec::as_slice)
    }

    /// The challengers of `claim`'s open disputes, in the order they
    /// challenged: dispute `(claim, challenger)` for each.
    pub fn challengers(&self, claim: &ClaimId) -> &[AccountId] {
        self.challengers.get(claim).map_or(&[], Vec::as_slice)
    }

    /// Index the new pending claim `id` at `slot`.
    fn index(&mut self, slot: u64, id: ClaimId) {
        let mut ids = self.claims_at.get(&slot).cloned().unwrap_or_default();
        ids.push(id);
        self.claims_at.insert(slot, ids);
    }

    /// Take `id` out of the index at `slot`.
    fn unindex(&mut self, slot: u64, id: &ClaimId) {
        let Some(mut ids) = self.claims_at.get(&slot).cloned() else { return };
        ids.retain(|i| i != id);
        if ids.is_empty() {
            self.claims_at.remove(&slot);
        } else {
            self.claims_at.insert(slot, ids);
        }
    }

    /// The index slot of a pending claim.
    fn slot(&self, claim: &WorkClaim) -> Option<u64> {
        match claim.work {
            Work::Cache { .. } => Some(CACHE_CLAIMS),
            Work::Header { block, .. } => self.pending.get(&block).map(|b| b.entry.height),
        }
    }

    /// The dispute `(claim, challenger)` is open, or no longer.
    fn set_challenger(&mut self, claim: &ClaimId, challenger: &AccountId, open: bool) {
        let mut c = self.challengers.get(claim).cloned().unwrap_or_default();
        c.retain(|a| a != challenger);
        if open {
            c.push(*challenger);
        }
        if c.is_empty() {
            self.challengers.remove(claim);
        } else {
            self.challengers.insert(*claim, c);
        }
    }

    pub(crate) fn records(&self, out: &mut Vec<StoredChange>) {
        self.pending.stored_records(tags::PENDING, out);
        self.windows.stored_records(tags::PENDING_WINDOW, out);
        self.claims.stored_records(tags::CLAIM, out);
        self.closed.stored_records(tags::CLOSED, out);
        self.disputes.stored_records(tags::DISPUTE, out);
        self.stakes.stored_records(tags::STAKE, out);
        self.programs.stored_records(tags::PROGRAMS, out);
        self.claims_at.stored_records(tags::CLAIMS_AT, out);
        self.challengers.stored_records(tags::CHALLENGERS, out);
    }

    pub(crate) fn settle(&mut self) {
        self.pending.settle();
        self.windows.settle();
        self.claims.settle();
        self.closed.settle();
        self.disputes.settle();
        self.stakes.settle();
        self.programs.settle();
        self.claims_at.settle();
        self.challengers.settle();
    }

    pub(crate) fn load(&mut self, tag: u8, key: &[u8], value: Option<&[u8]>) -> Result<(), StoreError> {
        match tag {
            tags::PENDING => self.pending.load_stored(key, value),
            tags::PENDING_WINDOW => self.windows.load_stored(key, value),
            tags::CLAIM => self.claims.load_stored(key, value),
            tags::CLOSED => self.closed.load_stored(key, value),
            tags::DISPUTE => self.disputes.load_stored(key, value),
            tags::STAKE => self.stakes.load_stored(key, value),
            tags::PROGRAMS => self.programs.load_stored(key, value),
            tags::CLAIMS_AT => self.claims_at.load_stored(key, value),
            tags::CHALLENGERS => self.challengers.load_stored(key, value),
            _ => Err(StoreError::UnknownTag),
        }
    }

    pub(crate) fn misses(&self, out: &mut Misses) {
        self.pending.stored_misses(tags::PENDING, out);
        self.windows.stored_misses(tags::PENDING_WINDOW, out);
        self.claims.stored_misses(tags::CLAIM, out);
        self.closed.stored_misses(tags::CLOSED, out);
        self.disputes.stored_misses(tags::DISPUTE, out);
        self.stakes.stored_misses(tags::STAKE, out);
        self.programs.stored_misses(tags::PROGRAMS, out);
        self.claims_at.stored_misses(tags::CLAIMS_AT, out);
        self.challengers.stored_misses(tags::CHALLENGERS, out);
    }

    pub(crate) fn make_strict(&mut self) {
        self.pending.make_strict(tags::PENDING);
        self.windows.make_strict(tags::PENDING_WINDOW);
        self.claims.make_strict(tags::CLAIM);
        self.closed.make_strict(tags::CLOSED);
        self.disputes.make_strict(tags::DISPUTE);
        self.stakes.make_strict(tags::STAKE);
        self.programs.make_strict(tags::PROGRAMS);
        self.claims_at.make_strict(tags::CLAIMS_AT);
        self.challengers.make_strict(tags::CHALLENGERS);
    }

    pub(crate) fn changes(&self, out: &mut Vec<StoredChange>) {
        self.pending.stored_changes(tags::PENDING, out);
        self.windows.stored_changes(tags::PENDING_WINDOW, out);
        self.claims.stored_changes(tags::CLAIM, out);
        self.closed.stored_changes(tags::CLOSED, out);
        self.disputes.stored_changes(tags::DISPUTE, out);
        self.stakes.stored_changes(tags::STAKE, out);
        self.programs.stored_changes(tags::PROGRAMS, out);
        self.claims_at.stored_changes(tags::CLAIMS_AT, out);
        self.challengers.stored_changes(tags::CHALLENGERS, out);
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

    /// The difficulty window up to the pending block `block`, from its
    /// record: the window of the delta's base, or of the newest block of
    /// the delta that is final now (the tip, usually), with the blocks
    /// after it pushed.
    fn window_of(&self, chain: &HeaderChain, block: &Hash) -> Result<Window, Error> {
        if let Some((hash, w)) = &self.last_window {
            if hash == block {
                return Ok(w.clone());
            }
        }
        let (base, pushed) = match self.windows.get(block).ok_or(Error::InsufficientHistory)? {
            PendingWindow::Full(w) => return Ok(w.clone()),
            PendingWindow::Delta { base, pushed } => (base, pushed),
        };
        let extend = |mut w: Window, pushed: &[Pushed]| -> Result<Window, Error> {
            for p in pushed {
                w.push(p.timestamp, u128::from(p.difficulty), DIFFICULTY_BLOCKS_COUNT)?;
            }
            Ok(w)
        };
        // Cheapest first: the tip is in the head; a base kept whole or final
        // is one record; else the newest final block of the delta.
        let tip = *chain.tip();
        if let Some(i) = pushed.iter().position(|p| p.hash == tip.hash) {
            return extend(chain.window_for(&tip)?, &pushed[i + 1..]);
        }
        if *base == tip.hash {
            return extend(chain.window_for(&tip)?, pushed);
        }
        if let Some(PendingWindow::Full(w)) = self.windows.get(base) {
            return extend(w.clone(), pushed);
        }
        if let Some(e) = chain.get(base) {
            if let Ok(w) = chain.window_for(e) {
                return extend(w, pushed);
            }
        }
        for (i, p) in pushed.iter().enumerate().rev() {
            if let Some(e) = chain.get(&p.hash) {
                if let Ok(w) = chain.window_for(e) {
                    return extend(w, &pushed[i + 1..]);
                }
            }
        }
        Err(Error::InsufficientHistory)
    }

    /// The window record of a new pending block, `pushed` onto its parent
    /// `prev` (final if `parent_final`), whose whole window is `window`.
    fn window_record(&self, prev: &Hash, parent_final: bool, pushed: Pushed, window: &Window) -> PendingWindow {
        let delta = |base: Hash, mut before: Vec<Pushed>| {
            before.push(pushed);
            PendingWindow::Delta { base, pushed: before }
        };
        if parent_final {
            return delta(*prev, Vec::new());
        }
        match self.windows.get(prev) {
            Some(PendingWindow::Full(_)) => delta(*prev, Vec::new()),
            Some(PendingWindow::Delta { base, pushed: before }) if before.len() < MAX_WINDOW_DELTA => {
                delta(*base, before.clone())
            }
            _ => PendingWindow::Full(window.clone()),
        }
    }

    /// The active stake of `relayer`, about to back one more claim.
    fn backing(&self, relayer: &AccountId) -> Result<Stake, Error> {
        match self.stakes.get(relayer) {
            Some(s) if s.status == StakeStatus::Active => Ok(*s),
            Some(Stake { status: StakeStatus::Slashed, .. }) => Err(Error::StakeSlashed),
            _ => Err(Error::NotStaked),
        }
    }

    /// Record a new pending claim of a staked relayer.
    fn open_claim(&mut self, claimant: &AccountId, work: Work, steps: u64, now: u64) -> Result<ClaimId, Error> {
        if steps == 0 {
            return Err(Error::ZeroSteps);
        }
        let mut stake = self.backing(claimant)?;
        let id = claim_id(claimant, &work, steps);
        if self.claims.contains_key(&id) || self.closed.contains_key(&id) {
            return Err(Error::ClaimExists);
        }
        stake.pending = stake.pending.checked_add(1).ok_or(Error::StakeLocked)?;
        if let Work::Header { .. } = work {
            stake.claimed = stake.claimed.saturating_add(1);
        }
        self.stakes.insert(*claimant, stake);
        self.claims.insert(
            id,
            WorkClaim {
                work,
                steps,
                claimant: *claimant,
                clock: ChallengeClock::start(now),
                open: 0,
                state: ClaimState::Pending,
            },
        );
        Ok(id)
    }

    /// One pending claim of `relayer` fewer.
    fn release_stake(&mut self, relayer: &AccountId) {
        if let Some(s) = self.stakes.get_mut(relayer) {
            s.pending = s.pending.saturating_sub(1);
        }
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
        if let Some(slot) = self.slot(claim) {
            self.unindex(slot, id);
        }
        self.claims.remove(id);
        self.closed.insert(*id, how);
        self.release_stake(&claim.claimant);
        match claim.work {
            Work::Header { block, .. } => self.release_block(&block),
            Work::Cache { .. } => {
                self.programs.remove(id);
            }
        }
    }

    /// Why the pending claim `c` is to be dropped, if it is: its claimant
    /// was slashed, its cache claim was rejected, or its parent claim was
    /// closed while its parent block is not final.
    fn drop_reason(&self, chain: &HeaderChain, c: &WorkClaim) -> Result<Option<Closed>, Error> {
        if matches!(self.stakes.get(&c.claimant), Some(Stake { status: StakeStatus::Slashed, .. })) {
            return Ok(Some(Closed::Rejected));
        }
        let Work::Header { block, parent, cache, .. } = c.work else {
            return Ok(None);
        };
        if let Some(Closed::Rejected) = self.closed.get(&cache) {
            return Ok(Some(Closed::Rejected));
        }
        let Some(pc) = parent else { return Ok(None) };
        let prev = self.pending.get(&block).map(|b| b.entry.prev).ok_or(Error::UnknownBlock)?;
        if chain.get(&prev).is_some() {
            return Ok(None);
        }
        Ok(self.closed.get(&pc).copied())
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

    /// Pending blocks, claims, disputes and stakes.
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

    /// Stake (the relayer `relayer`) the config's stake, at clock time
    /// `now`: it may then claim. Returns the amount the program collects
    /// from the relayer. Refused if the relayer has a stake, or was slashed.
    pub fn stake(&mut self, relayer: &AccountId, _now: u64) -> Result<u128, Error> {
        let p = self.fraud_params()?;
        if self.fraud.stakes.contains_key(relayer) {
            return Err(Error::StakeExists);
        }
        self.fraud.stakes.insert(*relayer, Stake::new(p.stake));
        Ok(p.stake)
    }

    /// Name (the relayer `relayer`) the account it relays for, or none:
    /// recorded in its stake for other programs to read. Refused unless it
    /// has a stake that was not slashed.
    pub fn set_acts_for(&mut self, relayer: &AccountId, acts_for: Option<AccountId>) -> Result<(), Error> {
        self.fraud_params()?;
        let mut s = *self.fraud.stakes.get(relayer).ok_or(Error::NotStaked)?;
        if s.status == StakeStatus::Slashed {
            return Err(Error::StakeSlashed);
        }
        s.acts_for = acts_for;
        self.fraud.stakes.insert(*relayer, s);
        Ok(())
    }

    /// Stop claiming (the relayer `relayer`), at clock time `now`: the
    /// withdrawal delay starts.
    pub fn unstake(&mut self, relayer: &AccountId, now: u64) -> Result<(), Error> {
        self.fraud_params()?;
        let mut s = self.fraud.backing(relayer)?;
        s.status = StakeStatus::Leaving { since: now };
        self.fraud.stakes.insert(*relayer, s);
        Ok(())
    }

    /// Pay `relayer` its stake back (anyone may call it), at clock time
    /// `now`, once it has unstaked, the withdrawal delay has passed and no
    /// claim of its is pending. Its record goes: it may stake again.
    pub fn withdraw(&mut self, relayer: &AccountId, now: u64) -> Result<Settlement, Error> {
        let p = self.fraud_params()?;
        let s = *self.fraud.stakes.get(relayer).ok_or(Error::NotStaked)?;
        match s.status {
            StakeStatus::Leaving { since } if now >= since.saturating_add(p.withdraw_delay) && s.pending == 0 => {}
            StakeStatus::Slashed => return Err(Error::StakeSlashed),
            _ => return Err(Error::StakeLocked),
        }
        self.fraud.stakes.remove(relayer);
        Ok(Settlement::pay(*relayer, s.amount))
    }

    /// Claim (a staked relayer, `claimant`) that running the cache part from
    /// seed key `work.key` for `work.steps` steps ends with `work.commit`, at
    /// clock time `now`, storing the cache's superscalar `programs` (in the
    /// machine's encoding), which must be those the commitment names.
    /// Returns the claim's id.
    pub fn claim_cache(
        &mut self,
        claimant: &AccountId,
        work: &CacheWork,
        programs: &[u8],
        machine: &impl StepMachine,
        now: u64,
    ) -> Result<ClaimId, Error> {
        self.machine_params(machine)?;
        machine.check_programs(&work.commit, programs)?;
        let claimed = Work::Cache { key: work.key, commit: work.commit };
        let id = self.fraud.open_claim(claimant, claimed, work.steps, now)?;
        self.fraud.programs.insert(id, programs.to_vec());
        self.fraud.index(CACHE_CLAIMS, id);
        Ok(id)
    }

    /// Claim (a staked relayer, `claimant`) a header with its RandomX hash
    /// and the steps it takes from a cache claim, at clock time `now`. The
    /// header is checked as [`Attestation::submit_header`] checks one in
    /// `Unchecked` mode (links, timestamps, difficulty, transaction root,
    /// fork bound), its parent may be pending, `work.r` must meet its
    /// difficulty, and `work.cache` must be a pending or final cache claim of
    /// its seed. The block's entry is kept with it for
    /// [`Attestation::finalize`]. Returns the claim's id.
    pub fn claim_header(
        &mut self,
        claimant: &AccountId,
        header: &[u8],
        tx_root: &Hash,
        tx_count: u64,
        work: &HeaderWork,
        now: u64,
    ) -> Result<ClaimId, Error> {
        self.fraud_params()?;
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
                let (parent, window, seed, parent_final) = match self.chain.get(&prev) {
                    Some(parent) => {
                        let window = self.chain.child_window(parent)?;
                        (*parent, window, self.chain.seed_for(parent.height + 1, parent)?, true)
                    }
                    None => {
                        let parent = self.fraud.pending.get(&prev).cloned().ok_or(Error::UnknownParent)?;
                        let window = self.fraud.window_of(&self.chain, &prev)?;
                        let seed = self.fraud.seed_for(&self.chain, parent.entry.height + 1, &parent)?;
                        (parent.entry, window, seed, false)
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
                let pushed = Pushed {
                    hash,
                    timestamp: entry.timestamp,
                    difficulty: u64::try_from(difficulty).map_err(|_| Error::DifficultyOverflow)?,
                };
                let record = self.fraud.window_record(&prev, parent_final, pushed, &child);
                let block = PendingBlock {
                    entry,
                    header: header.to_vec(),
                    tx_root: *tx_root,
                    tx_count,
                    seed,
                    difficulty,
                    claims: 0,
                };
                (block, Some((record, child)))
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
        let id = self.fraud.open_claim(claimant, claimed, work.steps, now)?;
        self.fraud.index(block.entry.height, id);
        if let Some((record, child)) = window {
            self.fraud.windows.insert(hash, record);
            self.fraud.last_window = Some((hash, child));
        }
        self.fraud.pending.insert(hash, PendingBlock { claims: block.claims + 1, ..block });
        Ok(id)
    }

    /// [`Attestation::claim_header`] for each of `headers` in turn, as one:
    /// a header may be a child of an earlier one, naming its claim (whose id
    /// [`claim_id`] gives beforehand) as parent. Returns the claims' ids, in
    /// order. Refused if empty, or if any claim is.
    pub fn claim_headers(
        &mut self,
        claimant: &AccountId,
        headers: &[ClaimedHeader],
        now: u64,
    ) -> Result<Vec<ClaimId>, Error> {
        if headers.is_empty() {
            return Err(Error::EmptyBatch);
        }
        headers.iter().map(|h| self.claim_header(claimant, &h.header, &h.tx_root, h.tx_count, &h.work, now)).collect()
    }

    /// Challenge (anyone, on the config's challenger bond, which the program
    /// collects) the pending claim `claim` while its window runs, at clock
    /// time `now`: a dispute of `challenger`'s own opens on the whole run,
    /// the claimant to move. Refused for a claim that is to be dropped
    /// ([`Attestation::drop_claim`]). Returns its id.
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
        if self.fraud.drop_reason(&self.chain, &c)?.is_some() {
            return Err(Error::ClaimDroppable);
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
        self.fraud.set_challenger(claim, challenger, true);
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
    /// challenger. A witness that does not match the agreed root is refused,
    /// changing nothing. A step of a hash part may read the programs stored
    /// with the claim's cache claim.
    pub fn one_step(
        &mut self,
        caller: &AccountId,
        id: &DisputeId,
        witness: &[u8],
        machine: &impl StepMachine,
        now: u64,
    ) -> Result<Settlement, Error> {
        self.machine_params(machine)?;
        let d = self.move_of(id, caller, Party::Claimant, now)?;
        if d.hi - d.lo != 1 {
            return Err(Error::BadMove);
        }
        let cache = match self.fraud.claims.get(&id.0).map(|c| c.work) {
            Some(Work::Header { cache, .. }) => Some(cache),
            _ => None,
        };
        let programs = &self.fraud.programs;
        let stored = || cache.and_then(|c| programs.get(&c)).map(Vec::as_slice);
        let next = machine.step(&d.lo_root, witness, &stored)?;
        let winner = if next == d.hi_root { Party::Claimant } else { Party::Challenger };
        self.resolve(id, winner, now)
    }

    /// [`Attestation::one_step`] on a step checked elsewhere: the claimant's
    /// last move (`caller`, at clock time `now`) gives the step's
    /// [`StepVerdict`] instead of its witness. The verdict must be the
    /// config's machine's, step from the dispute's agreed root (else
    /// [`Error::StaleStep`]: the dispute moved since it was checked, or it is
    /// another dispute's), and if it was given programs, their commitments
    /// must be the claim's cache claim's. Whoever sends it must have checked
    /// it ([`StepVerdict::check`]); the attestation program takes it only from
    /// an actor of its own.
    pub fn one_step_verdict(
        &mut self,
        caller: &AccountId,
        id: &DisputeId,
        verdict: &StepVerdict,
        now: u64,
    ) -> Result<Settlement, Error> {
        let p = self.fraud_params()?;
        if verdict.machine != p.machine {
            return Err(Error::WrongMachine);
        }
        let d = self.move_of(id, caller, Party::Claimant, now)?;
        if d.hi - d.lo != 1 {
            return Err(Error::BadMove);
        }
        if verdict.from != d.lo_root {
            return Err(Error::StaleStep);
        }
        if let Some(given) = verdict.cache {
            let cache = match self.fraud.claims.get(&id.0).map(|c| c.work) {
                Some(Work::Header { cache, .. }) => cache,
                _ => return Err(Error::BadPrograms),
            };
            match self.fraud.claims.get(&cache) {
                Some(WorkClaim { work: Work::Cache { commit, .. }, .. }) if *commit == given => {}
                _ => return Err(Error::BadPrograms),
            }
        }
        let winner = if verdict.to == d.hi_root { Party::Claimant } else { Party::Challenger };
        self.resolve(id, winner, now)
    }

    /// Give up the dispute `id` (either party, `caller`, at any time): the
    /// other party wins.
    pub fn concede(&mut self, caller: &AccountId, id: &DisputeId, now: u64) -> Result<Settlement, Error> {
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
        self.resolve(id, winner, now)
    }

    /// End the dispute `id` (anyone) once the party to move has let its
    /// deadline pass by clock time `now`: the other party wins. A claimant
    /// does not lose this way a claim that is to be dropped
    /// ([`Attestation::drop_claim`]), which it may be unable to defend (its
    /// cache claim's programs gone): drop the claim, then close the dispute.
    pub fn timeout(&mut self, id: &DisputeId, now: u64) -> Result<Settlement, Error> {
        self.fraud_params()?;
        let d = self.fraud.disputes.get(id).ok_or(Error::UnknownDispute)?;
        let c = *self.fraud.claims.get(&id.0).ok_or(Error::UnknownClaim)?;
        if now <= d.deadline {
            return Err(Error::DeadlineNotPassed);
        }
        let winner = match d.turn {
            Party::Claimant => Party::Challenger,
            Party::Challenger => Party::Claimant,
        };
        if winner == Party::Challenger && self.fraud.drop_reason(&self.chain, &c)?.is_some() {
            return Err(Error::ClaimDroppable);
        }
        self.resolve(id, winner, now)
    }

    /// Close the dispute `id` (anyone) on a claim that closed meanwhile, by
    /// another dispute or a drop: the challenger's bond is returned.
    pub fn close_dispute(&mut self, id: &DisputeId) -> Result<Settlement, Error> {
        self.fraud_params()?;
        let d = self.fraud.disputes.get(id).cloned().ok_or(Error::UnknownDispute)?;
        if self.fraud.claims.contains_key(&id.0) {
            return Err(Error::DisputeLive);
        }
        self.fraud.disputes.remove(id);
        self.fraud.set_challenger(&id.0, &id.1, false);
        Ok(Settlement::pay(id.1, d.bond))
    }

    /// End the open dispute `id`, on a pending claim, in `winner`'s favour.
    /// A claimant who wins takes the challenger's bond; a challenger who
    /// wins slashes the claimant's stake, takes its share and its bond back,
    /// and the claim is rejected.
    fn resolve(&mut self, id: &DisputeId, winner: Party, now: u64) -> Result<Settlement, Error> {
        let p = self.fraud_params()?;
        let d = self.fraud.disputes.remove(id).ok_or(Error::UnknownDispute)?;
        let mut c = *self.fraud.claims.get(&id.0).ok_or(Error::UnknownClaim)?;
        self.fraud.set_challenger(&id.0, &id.1, false);
        match winner {
            Party::Claimant => {
                c.open -= 1;
                if c.open == 0 {
                    c.clock.resume(now);
                }
                self.fraud.claims.insert(id.0, c);
                Ok(Settlement::pay(c.claimant, d.bond))
            }
            Party::Challenger => {
                self.fraud.close(&id.0, &c, Closed::Rejected);
                let mut s = *self.fraud.stakes.get(&c.claimant).ok_or(Error::NotStaked)?;
                let slashed = s.amount;
                s.amount = 0;
                s.status = StakeStatus::Slashed;
                self.fraud.stakes.insert(c.claimant, s);
                let burnt = p.burnt(slashed);
                let reward = slashed - burnt;
                Ok(Settlement { payouts: vec![Payout { to: id.1, amount: d.bond.saturating_add(reward) }], burnt })
            }
        }
    }

    /// Make the pending claim `id` final (anyone), at clock time `now`, once
    /// its window has run with no dispute open, and for a header claim once
    /// its cache claim and its parent block are final. A header joins the
    /// chain with the entry its claim computed (see the module
    /// documentation), which moves the tip if it is the heaviest (the stall
    /// history records it); if it can no longer join (its branch fell past
    /// the fork bound or was pruned), its claim closes stale. A claim of a
    /// block made final meanwhile by another claim just closes. Refused for
    /// a claim to be dropped ([`Attestation::drop_claim`]). Says what it did
    /// ([`Finalized`]); a header claim whose block it added counts in its
    /// claimant's [`Stake::finalized`].
    pub fn finalize(&mut self, id: &ClaimId, now: u64) -> Result<Finalized, Error> {
        let p = self.fraud_params()?;
        let mut c = *self.fraud.claims.get(id).ok_or(Error::UnknownClaim)?;
        if c.state != ClaimState::Pending {
            return Err(Error::AlreadyFinal);
        }
        if c.open > 0 || c.clock.elapsed_at(now) < p.challenge_window {
            return Err(Error::NotFinalYet);
        }
        if matches!(self.fraud.stakes.get(&c.claimant), Some(Stake { status: StakeStatus::Slashed, .. })) {
            return Err(Error::ClaimDroppable);
        }
        let Work::Header { block, parent, cache, .. } = c.work else {
            c.state = ClaimState::Final;
            self.fraud.claims.insert(*id, c);
            self.fraud.release_stake(&c.claimant);
            self.fraud.unindex(CACHE_CLAIMS, id);
            return Ok(Finalized::Cache);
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
                    (true, _) | (false, Some(Closed::Rejected)) => return Err(Error::NotFinalYet),
                    // Stale, or final and pruned since.
                    (false, _) => true,
                },
            }
        };
        let mut added = false;
        if !stale && self.chain.get(&block).is_none() {
            let before = self.tip_time();
            match self.chain.insert_settled(b.entry, b.difficulty) {
                Ok(()) => {
                    let after = self.tip_time();
                    self.stalls.advance(now, before, after);
                    added = true;
                }
                Err(_) => stale = true,
            }
        }
        if stale {
            self.fraud.close(id, &c, Closed::Stale);
            return Ok(Finalized::Stale);
        }
        self.fraud.claims.remove(id);
        self.fraud.unindex(b.entry.height, id);
        self.fraud.release_stake(&c.claimant);
        self.fraud.release_block(&block);
        if !added {
            return Ok(Finalized::Already);
        }
        let mut acts_for = None;
        if let Some(s) = self.fraud.stakes.get_mut(&c.claimant) {
            s.finalized = s.finalized.saturating_add(1);
            acts_for = s.acts_for;
        }
        Ok(Finalized::Header(HeaderFinalized {
            claim: *id,
            block,
            height: b.entry.height,
            relayer: c.claimant,
            acts_for,
        }))
    }

    /// [`Attestation::finalize`] each of `ids` in turn, as one. Refused if
    /// empty, or if any is.
    pub fn finalize_all(&mut self, ids: &[ClaimId], now: u64) -> Result<Vec<Finalized>, Error> {
        if ids.is_empty() {
            return Err(Error::EmptyBatch);
        }
        ids.iter().map(|id| self.finalize(id, now)).collect()
    }

    /// Drop (anyone) the pending claim `id` if its claimant was slashed, if
    /// it is a header claim whose cache claim was rejected, or whose parent
    /// claim was closed while its parent block is not final. It closes as
    /// the claim relied on did: rejected (disputes open on it are then
    /// closed with [`Attestation::close_dispute`], their bonds returned), or
    /// stale, once no dispute on it is open. Nobody is slashed for a dropped
    /// claim.
    pub fn drop_claim(&mut self, id: &ClaimId) -> Result<(), Error> {
        self.fraud_params()?;
        let c = *self.fraud.claims.get(id).ok_or(Error::UnknownClaim)?;
        if c.state != ClaimState::Pending {
            return Err(Error::NotDroppable);
        }
        let how = self.fraud.drop_reason(&self.chain, &c)?.ok_or(Error::NotDroppable)?;
        if how == Closed::Stale && c.open > 0 {
            return Err(Error::NotDroppable);
        }
        self.fraud.close(id, &c, how);
        Ok(())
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
