//! A node's duties on a `FraudProof` attestation: relaying, watching and
//! disputes.
//!
//! * **Relaying** ([`MoneroAttestation::relay_claims`],
//!   [`MoneroAttestation::finalize_claims`]): the configured account, once
//!   staked ([`MoneroAttestation::stake`]), claims the node's headers in
//!   batches (`ClaimHeaders`), each with its RandomX hash computed here, and
//!   the cache of each seed it needs (`ClaimCache`); it finalizes its claims
//!   once their challenge windows have run (`FinalizeAll`).
//! * **Defending** ([`MoneroAttestation::defend`]): when a claim of its own
//!   is challenged, it answers every round from its own run of the step
//!   machine (`Bisect`, then `OneStep`), and claims the bond of a challenger
//!   who lets a deadline pass (`Timeout`). That is its own stake at risk, and
//!   relaying is already automated, so it needs no one.
//! * **Watching** ([`MoneroAttestation::suspicious`]): it reads the pending
//!   claims (the attestation's index of claims by height), recomputes each
//!   one's RandomX run, and compares each block with the node's chain. A
//!   claim whose run does not end where it says (a forged proof of work, or
//!   a forged cache) is challengeable; a header with a valid proof of work
//!   that is not the node's block at its height is reported as such, without
//!   a challenge: a fraud proof shows only that a run is wrong, and a valid
//!   block off Monero's main chain loses to the heavier main chain the
//!   honest relayers claim, or falls past the fork bound.
//! * **Challenging** ([`MoneroAttestation::challenge`]): never on its own. A
//!   person starts a challenge, posting the challenger's bond; from then on
//!   the module plays every round to the end ([`MoneroAttestation::play`]):
//!   `Choose` from its own run, `Timeout` when the claimant misses a
//!   deadline, `CloseDispute` for the bond back when another dispute settled
//!   the claim first. A round it misses (the node offline past a response
//!   window) loses the dispute and the bond: the person agreed to that by
//!   starting it.
//!
//! What it must remember across a restart (its claims, its cache claims, the
//! disputes it is party to) is [`DutyState`], saved as JSON by the glue; the
//! runs of the step machine are recomputed when needed.
//!
//! RandomX is computed by `monero-randomx`, the pure-Rust step machine the
//! disputes run on (bit-exact with the reference library), so the module
//! needs no C++ build: a cache takes about 2 s and a hash about 1 s on a
//! desktop, each cache 256 MiB (514 MiB with its Merkle tree while built).

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};

use borsh::BorshDeserialize;
use monero_attestation_types::{
    burn_account, challengers_key, claim_key, claims_at_key, closed_key, dispute_key, dry_run, main_key, pending_key,
    record_account, state_account, AttestationHead, AttestationMessage, CacheWork, Claim, ClaimId, ClaimState,
    ClaimedHeader, Closed, Dispute, DisputeId, Finalized, FraudProofParams, HeaderWork, Party, PendingBlock, PowMode,
    Settlement, Stake, StakeStatus, Work, WorkClaim, CACHE_CLAIMS,
};
use monero_lightclient::{
    block::hash_block,
    chain::seed_height,
    fraud::{claim_id, CacheCommit, ChallengeClock},
};
use monero_randomx::{
    fraud::RandomX,
    prover::{Run, SealedCache},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{guard::is_unreachable, AccountId, Hash, Lez, MoneroAttestation, Node, Result};

/// LEZ's native token program: its actor on an account holds the account's
/// native balance.
pub const NATIVE_TOKEN_PROGRAM: AccountId = [0; 32];

/// Headers per `ClaimHeaders` by default: a batch of 8 is 3.0M cycles, well
/// under LEZ's 10M cap, and costs 5.5M fee units a header with its
/// finalizing, against 13.8M one by one.
pub const DEFAULT_BATCH: u64 = 8;

/// The most headers a batch may hold: a `ClaimHeaders` of 16 headers on a
/// pending parent is about 6M cycles.
pub const MAX_BATCH: u64 = 16;

// ---------------------------------------------------------------------------
// RandomX, recomputed.

/// A seed's cache, and what a cache claim of it says.
pub struct Seed {
    /// The seed key (the seed block's hash).
    pub key: Hash,
    /// Steps the cache part takes.
    pub steps: u64,
    /// The cache's commitments.
    pub commit: CacheCommit,
    /// Its superscalar programs, as a cache claim stores them.
    pub programs: Vec<u8>,
    /// The cache, for hash runs.
    pub sealed: Arc<SealedCache>,
}

/// The caches of the last few seeds, shared by every user in the process.
fn seeds() -> &'static Mutex<Vec<Arc<Seed>>> {
    static SEEDS: OnceLock<Mutex<Vec<Arc<Seed>>>> = OnceLock::new();
    SEEDS.get_or_init(|| Mutex::new(Vec::new()))
}

/// How many seeds' caches are kept (256 MiB each): the current epoch's and
/// the next's, and one more for forks across an epoch boundary.
const SEEDS_KEPT: usize = 3;

/// The cache of seed `key`, computed once.
pub fn seed(key: &Hash) -> Result<Arc<Seed>> {
    if let Some(s) = seeds().lock().map_err(|e| e.to_string())?.iter().find(|s| &s.key == key) {
        return Ok(s.clone());
    }
    let mut run = Run::cache(key).ok_or("RandomX: bad seed key")?;
    let steps = run.run_to_end();
    let (root, programs_hash) = run.cache_commit().ok_or("RandomX: the cache part did not halt")?;
    let programs = borsh::to_vec(&run.state().superscalar).map_err(|e| e.to_string())?;
    let sealed = Arc::new(run.into_sealed().ok_or("RandomX: no cache")?);
    let s =
        Arc::new(Seed { key: *key, steps, commit: CacheCommit { root, programs: programs_hash }, programs, sealed });
    let mut kept = seeds().lock().map_err(|e| e.to_string())?;
    kept.push(s.clone());
    if kept.len() > SEEDS_KEPT {
        kept.remove(0);
    }
    Ok(s)
}

/// The RandomX hash of `blob` under `seed` and the steps its hash part
/// takes, computed once.
pub fn true_hash(seed: &Seed, blob: &[u8]) -> (Hash, u64) {
    type Memo = Mutex<BTreeMap<(Hash, Vec<u8>), (Hash, u64)>>;
    static HASHES: OnceLock<Memo> = OnceLock::new();
    let memo = HASHES.get_or_init(|| Mutex::new(BTreeMap::new()));
    let k = (seed.key, blob.to_vec());
    if let Some(v) = memo.lock().ok().and_then(|m| m.get(&k).copied()) {
        return v;
    }
    let mut run = Run::hash(seed.sealed.clone(), blob);
    run.set_interval(0);
    let steps = run.run_to_end();
    let r = run.state().result().expect("a halted hash part has a hash");
    if let Ok(mut m) = memo.lock() {
        if m.len() > 4096 {
            m.clear();
        }
        m.insert(k, (r, steps));
    }
    (r, steps)
}

/// A claim's run of the step machine, as it truly goes, for disputes.
struct TrueRun {
    run: Run,
    /// Whether it is a cache part (no automatic checkpoints: each is 256 MiB;
    /// one is kept at the disputed range's start).
    cache: bool,
}

impl TrueRun {
    fn root_at(&mut self, step: u64) -> Hash {
        self.run.root_at(step)
    }

    /// Keep a checkpoint at the disputed range's start, and none outside it.
    fn narrowed(&mut self, lo: u64, hi: u64) {
        if self.cache {
            self.run.seek(lo);
            self.run.checkpoint();
            self.run.retain_checkpoints(lo..=hi);
        }
    }
}

// ---------------------------------------------------------------------------
// What the duties remember.

/// A claim the configured account made and still has pending.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnClaim {
    /// The claim.
    pub id: ClaimId,
    /// The program it was made on.
    pub program: AccountId,
    /// Its block's height and hash, for a header claim.
    pub block: Option<(u64, Hash)>,
    /// When it was claimed (the attestation's clock, ms): its challenge
    /// window started then. Claims saved before this was kept have none.
    #[serde(default)]
    pub claimed_at: Option<u64>,
}

/// How many records one pass of the duties reads at most, by duty. `lez_core`
/// answers one call at a time and a push's transactions wait their turn
/// behind the reads, so what a pass reads is bounded: a pass that read
/// everything it owns would grow with the claims, and slow the push that
/// makes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassReads {
    /// Own claims read (to see a challenge, or that a claim is final).
    pub claims: usize,
    /// Index reads of the watch (a height's claims; the cache claims), each
    /// with the claims of other relayers it finds new.
    pub watch: usize,
}

impl PassReads {
    /// A pass with no push running: a lot, still bounded.
    pub const IDLE: PassReads = PassReads { claims: 64, watch: 32 };
    /// A pass while a push sends: a trickle, so that the push goes first.
    pub const PUSHING: PassReads = PassReads { claims: 4, watch: 4 };
    /// No bound: a call that is asked to read everything.
    pub const ALL: PassReads = PassReads { claims: usize::MAX, watch: usize::MAX };
}

/// The most own claims one `FinalizeAll` holds (a pass offers at most this
/// many, and reads each one it tries).
///
/// **6, for about 2.2M cycles.** A `FinalizeAll` costs about 0.7M cycles and
/// 0.25M to 0.3M for each claim, a little more as it grows (measured with
/// `attestation_smoke local`, which gives what the sequencer charges, on the
/// v0.3.13 guest: 1 claim 0.91M, 2 1.13M, 4 1.59M, 5 1.87M, 6 2.17M, 8 2.64M,
/// 16 5.0M to 5.3M; one batch of 7 came to 2.72M, one that rewrote more
/// records). LEZ caps a transaction at `MAX_GAS_EXEC`, 10M, and a *block* at
/// the same, with a target of 5M (`TARGET_GAS_EXEC`): a block above the target
/// raises the base fee. So a batch is sized to stay far under the target,
/// about 2.5M at most with a spike, where one transaction does not fill a
/// block or crowd out the others: 6 claims, not what fits in 10M (about 30).
/// Until v0.3.13 the batch was 64 (about 20M): the wallet refused every send.
/// The transaction's gas limit is left to the wallet (the module sends no fee
/// parameters), which sets it to the cycles it measures plus 25%.
pub const FINALIZE_BATCH: usize = 6;

/// Whether `error` is LEZ's wallet refusing to send a transaction because it
/// would run out of cycles (or revert): the wallet simulates a public
/// transaction first, and refuses one that would revert, before anything is
/// sent. What the module sees of it is lez_core's `not sent:
/// send_generic_public_transaction: wallet FFI error 26` (`WouldRevert`: the
/// wallet's `SimulatedRevert`, whose reason, `Execution exceeded its cycle
/// budget of … cycles`, is only in lez_core's log), so the code is matched, and
/// the reason too, in case a later lez_core says it.
///
/// A `WouldRevert` can have another cause than cycles, but the module's own
/// dry run has passed by then, so a smaller batch is still the one thing to
/// try; and it is only tried, and costs nothing, as the refusal comes before
/// the transaction is sent.
pub fn out_of_cycles(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    // The code, not a longer number that starts with it.
    let code = "wallet ffi error 26";
    let coded = e.match_indices(code).any(|(i, _)| !e[i + code.len()..].starts_with(|c: char| c.is_ascii_digit()));
    coded
        || e.contains("cycle budget")
        || e.contains("simulatedrevert")
        || e.contains("simulated revert")
        || e.contains("wouldrevert")
}

/// How many own claims `FinalizeAll` offers, and whether finalizing fails:
/// memory only (a restart starts from [`FINALIZE_BATCH`]), kept in
/// [`DutyState`] so that a push job's copy of the duties carries it and
/// hands it back, and `push_status` can read it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinalizeNote {
    /// The most claims the next `FinalizeAll` holds; 0 until one was tried
    /// (then [`FINALIZE_BATCH`]).
    size: usize,
    /// Why the last finalizing failed, if it did.
    pub failing: Option<FinalizeFailure>,
}

/// A finalizing that failed, and has not succeeded since.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizeFailure {
    /// The last error.
    pub error: String,
    /// Passes in a row that failed.
    pub failures: u32,
    /// When the first of them failed (wall clock, ms).
    pub since: u64,
    /// How many own claims were ready to finalize at the last failure.
    pub waiting: usize,
}

impl FinalizeNote {
    /// The most claims the next `FinalizeAll` holds.
    pub fn batch(&self) -> usize {
        if self.size == 0 {
            FINALIZE_BATCH
        } else {
            self.size.min(FINALIZE_BATCH)
        }
    }

    /// A `FinalizeAll` of `tried` claims was refused for want of cycles: the
    /// next starts from half as many (at least one).
    fn refused(&mut self, tried: usize) {
        self.size = (tried / 2).max(1);
    }

    /// A `FinalizeAll` of `sent` claims went through: a full one lets the
    /// next try twice as many, up to [`FINALIZE_BATCH`]; one that was not full
    /// proves nothing about a bigger one.
    fn sent(&mut self, sent: usize) {
        if sent >= self.batch() {
            self.size = self.batch().saturating_mul(2).min(FINALIZE_BATCH);
        }
        self.failing = None;
    }

    /// Finalizing failed with `error`, `waiting` claims being ready.
    pub fn failed(&mut self, error: String, waiting: usize, now: u64) {
        let (failures, since) = self.failing.as_ref().map_or((1, now), |f| (f.failures.saturating_add(1), f.since));
        self.failing = Some(FinalizeFailure { error, failures, since, waiting });
    }

    /// What `push_status` says of it (`autoRelay.finalize`): null while
    /// finalizing works, else `{ error, failures, since, waiting, batch }`.
    pub fn json(&self) -> Value {
        match &self.failing {
            None => Value::Null,
            Some(f) => json!({
                "error": f.error,
                "failures": f.failures,
                "since": f.since,
                "waiting": f.waiting,
                "batch": self.batch(),
            }),
        }
    }
}

/// Send `ready` (oldest first) as `FinalizeAll`s through `send`, starting from
/// the note's batch: when `send` is refused for want of cycles
/// ([`out_of_cycles`]) the same pass tries again with half as many claims
/// (the oldest), down to one; any other error, or one claim refused, is the
/// error. The note remembers the size that went through (and grows it again
/// after a full batch). Returns how many claims went through, and what `send`
/// answered for them.
pub fn finalize_in_steps<T>(
    note: &mut FinalizeNote,
    ready: &[ClaimId],
    mut send: impl FnMut(&[ClaimId]) -> Result<T>,
) -> Result<(usize, T)> {
    let mut n = ready.len().min(note.batch());
    loop {
        match send(&ready[..n]) {
            Ok(done) => {
                note.sent(n);
                return Ok((n, done));
            }
            Err(e) if n > 1 && out_of_cycles(&e) => {
                eprintln!("monero_attestation_module: finalize: {n} claims refused for want of cycles: {e}");
                note.refused(n);
                n = note.batch();
            }
            Err(e) => return Err(e),
        }
    }
}

/// How long a claim known past its challenge window is left unread: nothing
/// can change it but a finalizing, which the duties do themselves. Read again
/// after this, in case someone else finalized it.
const QUIET_RECHECK_MS: u64 = 10 * 60 * 1000;

/// What a pass last read of an own claim: all it needs to know when the claim
/// can change again. Memory only: a restart reads each claim again.
#[derive(Clone, Copy, Debug)]
struct Seen {
    /// When it was read (the attestation's clock, ms).
    at: u64,
    clock: ChallengeClock,
    /// Disputes open on it.
    open: u32,
    /// Reads in a row that found no record: a final claim's record is gone,
    /// but so is one that a failed read gave as missing (`Lez::account`'s
    /// `Null`). Two in a row, in two passes, and the claim is forgotten.
    gone: u8,
}

/// Why an own claim is read again, by urgency.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    /// A dispute is open on it: new challengers, or the end of it.
    Disputed,
    /// Its record was not found: once more, to be sure.
    Confirm,
    /// Its window has run since it was last read (or since it was claimed,
    /// if never read): once, to see it ended undisturbed or paused.
    Closing,
    /// Its window runs: a challenge may come.
    Open,
    /// Known past its window, long ago.
    Recheck,
}

/// Whether and why an own claim is read at `now`, with when it was last read
/// (0: never). A claim whose window ran undisturbed cannot be challenged any
/// more, so it is not read until it is finalized or [`QUIET_RECHECK_MS`] passes.
fn why_read(c: &OwnClaim, seen: Option<&Seen>, now: u64, window: u64) -> Option<(Why, u64)> {
    let Some(s) = seen else {
        let over = c.claimed_at.is_some_and(|t| now >= t.saturating_add(window));
        return Some((if over { Why::Closing } else { Why::Open }, 0));
    };
    if s.gone > 0 {
        return Some((Why::Confirm, s.at));
    }
    if s.open > 0 || s.clock.running_since.is_none() {
        return Some((Why::Disputed, s.at));
    }
    let counted = s.clock.elapsed_at(s.at);
    if counted < window {
        let ends = s.at.saturating_add(window - counted);
        return Some((if now >= ends { Why::Closing } else { Why::Open }, s.at));
    }
    (now.saturating_sub(s.at) >= QUIET_RECHECK_MS).then_some((Why::Recheck, s.at))
}

/// Whether the duties know an own claim's window has run undisturbed: it may
/// be finalized.
fn window_run(c: &OwnClaim, seen: Option<&Seen>, now: u64, window: u64) -> bool {
    match seen {
        Some(s) => s.gone == 0 && s.open == 0 && s.clock.running_since.is_some() && s.clock.elapsed_at(now) >= window,
        None => c.claimed_at.is_some_and(|t| now >= t.saturating_add(window)),
    }
}

/// Which side of a dispute the configured account is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Role {
    /// It challenged: a person started it.
    Challenger,
    /// Its claim was challenged.
    Claimant,
}

/// Where a dispute stands for the configured account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    /// Being played.
    Open,
    /// Won: as challenger, the claim was rejected and the claimant slashed
    /// (the bond back and the slashed stake's share paid); as claimant, the
    /// challenger's bond paid.
    Won,
    /// Lost: as challenger, the bond went to the claimant; as claimant, the
    /// stake was slashed.
    Lost,
    /// The claim closed by another dispute or a drop first: the challenger's
    /// bond returned.
    Closed,
}

/// A move in a dispute: one LEZ transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveKind {
    /// As claimant: bisect the disputed range from its own run.
    Bisect,
    /// As claimant: give the last step's witness.
    OneStep,
    /// As challenger: choose the part where the claimant's roots first
    /// leave its own run.
    Choose,
    /// As claimant: claim the bond of a challenger past its deadline.
    ClaimBond,
    /// As challenger: claim the win of a claimant past its deadline.
    ClaimWin,
    /// As challenger: close a dispute whose claim closed first, to take the
    /// bond back.
    Close,
}

/// A move the configured account owes in a dispute, found by a pass that
/// does not send ([`MoneroAttestation::refresh`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Due {
    /// What the move is.
    pub kind: MoveKind,
    /// Until when it can be made without forfeiting (the attestation's
    /// clock, ms); none for a claim on the other party's missed deadline.
    pub deadline: Option<u64>,
}

/// What one look at a dispute did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// The entry changed.
    pub changed: bool,
    /// The move sent, if one was.
    pub sent: Option<MoveKind>,
}

/// A dispute the configured account is party to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputeEntry {
    /// The attestation program.
    pub program: AccountId,
    /// The disputed claim.
    pub claim: ClaimId,
    /// The challenger.
    pub challenger: AccountId,
    /// Which side the configured account is on.
    pub role: Role,
    /// Where it stands.
    pub outcome: Outcome,
    /// Rounds played: each claimant's bisection and challenger's choice is
    /// one move; a round is a bisection and the choice that answers it.
    pub rounds: u32,
    /// The dispute as last read, if open.
    pub last: Option<Dispute>,
    /// The claim's block, for a header claim.
    pub block: Option<(u64, Hash)>,
    /// Why it was challenged, as detection said.
    pub reason: Option<String>,
    /// The last thing done, for the person watching.
    pub note: String,
    /// The move it awaits from the configured account, as the last pass
    /// that did not send found it. Not saved: the next pass finds it again.
    #[serde(skip)]
    pub due: Option<Due>,
}

impl DisputeEntry {
    fn id(&self) -> DisputeId {
        (self.claim, self.challenger)
    }
}

/// What the duties keep across restarts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DutyState {
    /// The configured account's pending claims.
    pub own: Vec<OwnClaim>,
    /// Its cache claims, by program and seed key.
    pub caches: Vec<(AccountId, Hash, ClaimId)>,
    /// The disputes it is party to, settled ones included.
    pub disputes: Vec<DisputeEntry>,
    /// The suspicious claims already announced.
    pub reported: Vec<ClaimId>,
    /// How finalizing goes: not saved.
    #[serde(skip)]
    pub finalize: FinalizeNote,
}

/// Something for the module to announce.
#[derive(Clone, Debug, PartialEq)]
pub enum DutyEvent {
    /// A claim the module finds false, or a block off the node's chain: a
    /// [`Suspicious`] as JSON.
    FraudDetected(Value),
    /// A dispute the configured account is party to moved: its status as
    /// [`MoneroAttestation::dispute_status`] gives it.
    DisputeChanged(Value),
}

/// What a push tells whoever watches it, and what that may tell it
/// ([`MoneroAttestation::push_headers_with`]).
pub trait PushObserver {
    /// What the push will do: `total` headers from height `from`.
    fn planned(&mut self, from: u64, total: u64);
    /// A header transaction was sent: heights below `upto` are pushed.
    fn sent(&mut self, upto: u64);
    /// Whether to stop before the next transaction.
    fn stop(&mut self) -> bool {
        false
    }
    /// Called before each transaction: holds the push back while a person
    /// waits for LEZ's wallet ([`crate::jobs::PushJobs::step_aside`]).
    fn wait_turn(&mut self) {}
    /// A step ended, sent or not: the duties as the push left them.
    fn synced(&mut self, _duties: &Duties) {}
    /// Whether the push finalizes the claims whose windows have run, now,
    /// between two transactions: autoRelay's catch-up does, being the one
    /// sender of the account's claims while it runs (a finalizing sent by
    /// another thread would change the stake record the next claim is built
    /// on, and refuse it).
    fn finalizing(&mut self) -> bool {
        false
    }
}

/// A push nobody watches.
struct NoObserver;

impl PushObserver for NoObserver {
    fn planned(&mut self, _: u64, _: u64) {}
    fn sent(&mut self, _: u64) {}
}

// ---------------------------------------------------------------------------
// What the pass relays, and why it does not.

/// Why `autoRelay` cannot relay now, as `push_status` says it
/// (`autoRelay.why`, [`WaitWhy::code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitWhy {
    /// No LEZ account is configured: nothing signs.
    NoAccount,
    /// No attestation is configured.
    NoAttestation,
    /// LEZ's wallet is closed (or holds no account): nothing can be read from
    /// or sent to LEZ.
    WalletClosed,
    /// The attestation cannot be read: not initialized yet, or LEZ does not
    /// answer.
    AttestationUnreadable,
    /// The attestation's program check refuses it (a build this module does
    /// not ship with, a mutable program): nothing is sent to it.
    ProgramRefused,
    /// The account has no stake on the attestation (`stake`).
    NotStaked,
    /// It has one that takes no new claims (leaving, or slashed).
    StakeNotActive,
    /// The Monero node cannot be read.
    NodeUnreachable,
    /// A push started by hand runs: autoRelay goes on from the tip when it
    /// has ended.
    ManualPush,
}

impl WaitWhy {
    /// The machine-readable name.
    pub fn code(self) -> &'static str {
        match self {
            WaitWhy::NoAccount => "no_account",
            WaitWhy::NoAttestation => "no_attestation",
            WaitWhy::WalletClosed => "wallet_closed",
            WaitWhy::AttestationUnreadable => "attestation_unreadable",
            WaitWhy::ProgramRefused => "program_refused",
            WaitWhy::NotStaked => "not_staked",
            WaitWhy::StakeNotActive => "stake_not_active",
            WaitWhy::NodeUnreachable => "node_unreachable",
            WaitWhy::ManualPush => "manual_push",
        }
    }
}

/// A reason `autoRelay` waits, with the words for a person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wait {
    pub why: WaitWhy,
    pub reason: String,
}

impl Wait {
    pub fn new(why: WaitWhy, reason: impl Into<String>) -> Self {
        Wait { why, reason: reason.into() }
    }
}

/// What a pass found of the relaying it is asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Relayed {
    /// Nothing was asked of the pass: `autoRelay` is off, a push sends, or it
    /// holds off after a failure.
    Idle,
    /// The attestation has every header the node has.
    Level,
    /// A batch was claimed (or, on an `Unchecked` attestation, submitted):
    /// the heights `[from, to)`, with `behind` headers missing before it.
    Batch { from: u64, to: u64, behind: u64 },
    /// More than a batch is missing and the pass was asked to leave it to a
    /// push job: nothing was claimed. The job pushes up to `to_height`.
    CatchUp { behind: u64, to_height: u64 },
    /// It cannot relay now, for a reason that is no failure.
    Waiting(Wait),
    /// It tried and failed: the error.
    Failed(String),
}

/// How a pass of the duties stands to the other senders of the account's
/// transactions ([`MoneroAttestation::tick_as`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassMode {
    /// No push runs: with `autoRelay`, the pass finalizes and claims one
    /// batch.
    Alone,
    /// [`PassMode::Alone`], but when more than a batch is missing it claims
    /// nothing and says so ([`Relayed::CatchUp`]): the caller starts a push
    /// job, which goes at the pace of a push.
    Catching,
    /// `autoRelay` holds off after a failure: the pass finalizes, but claims
    /// nothing.
    Held,
    /// A person waits for LEZ's wallet: the pass neither claims nor
    /// finalizes. Disputes, which have deadlines, are answered as ever.
    Aside,
    /// A push started by hand sends: no relaying and no finalizing from the
    /// pass, and a trickle of reads.
    Push,
    /// `autoRelay`'s own push job sends (and finalizes, between its
    /// transactions): the pass relays and finalizes nothing, and reads a
    /// trickle. Disputes are answered as ever.
    CatchUp,
}

/// What a pass did.
#[derive(Clone, Debug, PartialEq)]
pub struct TickOut {
    pub events: Vec<DutyEvent>,
    /// Errors of the duties, as text.
    pub errors: Vec<String>,
    /// What it found of relaying.
    pub relayed: Relayed,
}

impl TickOut {
    /// A duty's events, or its error as `what: error`.
    fn collect(&mut self, r: Result<Vec<DutyEvent>>, what: &str) {
        match r {
            Ok(e) => self.events.extend(e),
            Err(e) => self.errors.push(format!("{what}: {e}")),
        }
    }
}

/// What a batch is built on: where the account's claims go on, and what the
/// node has beyond.
#[derive(Clone, Debug)]
pub struct RelayPlan {
    /// The height, hash and claim the next header is the child of.
    parent: (u64, Hash, Option<ClaimId>),
    /// The node's block count.
    count: u64,
    /// Headers per claim.
    batch: u64,
}

impl RelayPlan {
    /// The next height to claim.
    pub fn from(&self) -> u64 {
        self.parent.0 + 1
    }

    /// Headers the node has that the account's claims lack.
    pub fn behind(&self) -> u64 {
        self.count.saturating_sub(self.from())
    }

    /// Headers per claim.
    pub fn batch(&self) -> u64 {
        self.batch
    }
}

/// Why a plan was not made.
enum Stop {
    Wait(Wait),
    Error(String),
}

impl Stop {
    fn text(self) -> String {
        match self {
            Stop::Wait(w) => w.reason,
            Stop::Error(e) => e,
        }
    }
}

/// An error of reading the attestation's root, as the reason to wait it is.
fn read_wait(e: String) -> Wait {
    match read_stop(e.clone()) {
        Stop::Wait(w) => w,
        Stop::Error(_) => Wait::new(WaitWhy::AttestationUnreadable, e),
    }
}

/// An error of reading LEZ or the node, as a reason to wait if it is one.
fn read_stop(e: String) -> Stop {
    if e.contains("monero_node_module") {
        Stop::Wait(Wait::new(WaitWhy::NodeUnreachable, e))
    } else if e.contains("is not initialized") || is_unreachable(&e) {
        Stop::Wait(Wait::new(WaitWhy::AttestationUnreadable, e))
    } else {
        Stop::Error(e)
    }
}

/// The duties' memory: what is saved, and the runs kept for disputes.
#[derive(Default)]
pub struct Duties {
    /// What is saved.
    pub state: DutyState,
    /// Where it is saved, if anywhere.
    pub path: Option<PathBuf>,
    runs: BTreeMap<ClaimId, TrueRun>,
    /// What passes last read of each own claim.
    seen: BTreeMap<ClaimId, Seen>,
    /// Where the watch goes on at its next pass: the height it stopped at;
    /// none when its last round was complete.
    scan: Option<u64>,
    /// Whether the account's claims on LEZ were looked for since these were loaded ([`Self::remember`]).
    recalled: bool,
}

impl Duties {
    /// The duties saved at `path`, or none yet.
    pub fn load(path: Option<PathBuf>) -> Self {
        let state = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Duties { state, path, ..Duties::default() }
    }

    /// A copy of `state` that saves nowhere: the duties as last left, to
    /// read while another thread holds them.
    pub fn view(state: DutyState) -> Self {
        Duties { state, ..Duties::default() }
    }

    /// Save them, if they have a path.
    pub fn save(&self) -> Result<()> {
        if let Some(p) = &self.path {
            let s = serde_json::to_string_pretty(&self.state).map_err(|e| e.to_string())?;
            // Killed while it writes, the module finds the last ones whole.
            let new = p.with_extension("json.new");
            std::fs::write(&new, s)
                .and_then(|()| std::fs::rename(&new, p))
                .map_err(|e| format!("cannot save the duties: {e}"))?;
        }
        Ok(())
    }

    /// Forget the own claims `ids`: finalized (or final) elsewhere.
    pub fn forget(&mut self, ids: &BTreeSet<ClaimId>) {
        self.state.own.retain(|c| !ids.contains(&c.id));
        for id in ids {
            self.seen.remove(id);
        }
    }

    /// Remember the account's claim `id` as LEZ has it, if it is not already: one whose transaction landed while
    /// the module was killed, or after its send was given up, is known to LEZ only.
    fn remember(&mut self, program: &AccountId, id: ClaimId, block: Option<(u64, Hash)>, claim: &WorkClaim) {
        if claim.state == ClaimState::Pending && !self.state.own.iter().any(|c| c.id == id) {
            let claimed_at = claim.clock.running_since.map(|t| t.saturating_sub(claim.clock.elapsed));
            self.state.own.push(OwnClaim { id, program: *program, block, claimed_at });
        }
    }

    fn entry(&mut self, id: &DisputeId) -> Option<&mut DisputeEntry> {
        self.state.disputes.iter_mut().find(|d| d.id() == *id)
    }
}

// ---------------------------------------------------------------------------
// Detection.

/// Why a claim looks wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// A header claim whose RandomX hash is not the header's (or whose run
    /// is shorter than the real one): its proof of work is forged.
    /// Challengeable.
    InvalidPow,
    /// A cache claim whose commitments (or step count) are not its seed's
    /// cache's. Challengeable.
    InvalidCache,
    /// A header claim relying on a cache claim that is forged: challenge the
    /// cache claim, which takes this one down with it.
    ForgedCache,
    /// A header with a valid proof of work that is not the node's block at
    /// its height: an orphan or a private fork. Not a fraud a proof can
    /// show; the heavier main chain wins, and the fork bound limits how
    /// deep a fork may reach.
    NotOnMainChain,
}

impl Reason {
    /// Whether a fraud proof can show it (on this claim, or for
    /// [`Reason::ForgedCache`] on its cache claim).
    pub fn challengeable(self) -> bool {
        !matches!(self, Reason::NotOnMainChain)
    }
}

/// A pending claim the module finds wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suspicious {
    /// The attestation program.
    pub program: AccountId,
    /// The claim.
    pub claim: ClaimId,
    /// What it claims: a header's block (height, hash), or none for a cache
    /// claim.
    pub block: Option<(u64, Hash)>,
    /// The relayer who claimed it.
    pub relayer: AccountId,
    /// Why.
    pub reason: Reason,
    /// The claim to challenge: this one, or its cache claim for
    /// [`Reason::ForgedCache`]; none if not challengeable.
    pub target: Option<ClaimId>,
    /// When its challenge window ends (LEZ milliseconds), if it is running;
    /// `None` while a dispute pauses it.
    pub window_ends_at: Option<u64>,
    /// The challenger's bond.
    pub challenge_bond: u128,
    /// Challengers with open disputes on it.
    pub challengers: Vec<AccountId>,
}

impl Suspicious {
    /// As the module's calls give it.
    pub fn to_json(&self) -> Value {
        json!({
            "program": hex::encode(self.program),
            "claimHash": hex::encode(self.claim),
            "kind": if self.block.is_some() { "header" } else { "cache" },
            "height": self.block.map(|b| b.0),
            "blockHash": self.block.map(|b| hex::encode(b.1)),
            "relayer": hex::encode(self.relayer),
            "reason": self.reason,
            "challengeable": self.target.is_some(),
            "challengeClaim": self.target.map(hex::encode),
            "windowEndsAt": self.window_ends_at,
            "challengeBond": self.challenge_bond.to_string(),
            "challengers": self.challengers.iter().map(hex::encode).collect::<Vec<_>>(),
        })
    }
}

/// What detection makes of a claim, kept per claim (claims never change).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Fine,
    Wrong(Reason),
}

fn verdicts() -> &'static Mutex<BTreeMap<ClaimId, Verdict>> {
    static V: OnceLock<Mutex<BTreeMap<ClaimId, Verdict>>> = OnceLock::new();
    V.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// A record's value, decoded.
fn decode<T: BorshDeserialize>(bytes: Option<Vec<u8>>, what: &str) -> Result<Option<T>> {
    bytes.map(|b| borsh::from_slice(&b).map_err(|e| format!("{what} record: {e}"))).transpose()
}

// ---------------------------------------------------------------------------
// The duties.

impl<N: Node, L: Lez> MoneroAttestation<N, L> {
    /// The configured attestation's root and fraud-proof parameters; `Err`
    /// unless it is in `FraudProof` mode.
    pub fn fraud_head(&self, program: &AccountId) -> Result<(AttestationHead, FraudProofParams)> {
        let head = self.head(program)?;
        match head.config.pow {
            PowMode::FraudProof(p) => Ok((head, p)),
            PowMode::Unchecked => Err("the attestation does not take fraud proofs (Unchecked mode)".into()),
        }
    }

    fn rec<T: BorshDeserialize>(&self, program: &AccountId, key: &[u8], what: &str) -> Result<Option<T>> {
        decode(self.record_of(program, key)?, what)
    }

    fn dry<T>(
        &self,
        program: &AccountId,
        head: &AttestationHead,
        f: impl FnMut(&mut monero_attestation_types::Attestation) -> T,
    ) -> Result<(T, Vec<Claim>)> {
        let (out, _, claims) =
            dry_run(head, |key| self.record_of(program, key), f).map_err(|e| format!("dry run: {e:?}"))?;
        Ok((out, claims))
    }

    /// [`Self::dry`] fetching through `memo`: a record read by one dry run is
    /// not read again by the next, as long as nothing is sent between them
    /// (`lez_core` answers one call at a time, and each read waits its turn).
    fn dry_memo<T>(
        &self,
        program: &AccountId,
        head: &AttestationHead,
        memo: &RefCell<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
        f: impl FnMut(&mut monero_attestation_types::Attestation) -> T,
    ) -> Result<(T, Vec<Claim>)> {
        let fetch = |key: &[u8]| {
            if let Some(v) = memo.borrow().get(key) {
                return Ok(v.clone());
            }
            let v = self.record_of(program, key)?;
            memo.borrow_mut().insert(key.to_vec(), v.clone());
            Ok::<_, String>(v)
        };
        let (out, _, claims) = dry_run(head, fetch, f).map_err(|e| format!("dry run: {e:?}"))?;
        Ok((out, claims))
    }

    /// Send `m` to `program`'s root: its records, the configured account
    /// signing as its actor if `sign`, paying `deposit` from its native
    /// balance into the vault if set, and the payees and burn sink of
    /// `paid`.
    fn send_fraud(
        &self,
        program: &AccountId,
        m: &AttestationMessage,
        sign: bool,
        deposit: bool,
        paid: Option<&Settlement>,
    ) -> Result<()> {
        let me = self.config.account_id()?;
        let mut actors = vec![(state_account(program), *program, false)];
        actors.extend(m.declared_records().iter().map(|k| (record_account(program, k), *program, false)));
        if sign {
            actors.push((me, *program, true));
        }
        let vault = state_account(program);
        let pays = paid.is_some_and(|p| p.total() > 0);
        if deposit || pays {
            actors.push((vault, NATIVE_TOKEN_PROGRAM, false));
        }
        if deposit {
            actors.push((me, NATIVE_TOKEN_PROGRAM, true));
        }
        if let Some(p) = paid {
            for to in p.payouts.iter().filter(|p| p.amount > 0).map(|p| p.to) {
                if !actors.contains(&(to, NATIVE_TOKEN_PROGRAM, false)) && !(deposit && to == me) {
                    actors.push((to, NATIVE_TOKEN_PROGRAM, false));
                }
            }
            if p.burnt > 0 {
                let sink = burn_account(program);
                actors.push((sink, *program, false));
                actors.push((sink, NATIVE_TOKEN_PROGRAM, false));
            }
        }
        self.send(actors, m)?;
        Ok(())
    }

    /// The configured account's stake on `program`, if any.
    pub fn own_stake(&self, program: &AccountId) -> Result<Option<Stake>> {
        self.relayer(program, &self.config.account_id()?)
    }

    /// Stake the configured account on the configured attestation: the
    /// config's stake moves from its native balance into the vault. Returns
    /// the amount.
    pub fn stake(&self) -> Result<u128> {
        let program = self.config.attestation()?;
        let me = self.config.account_id()?;
        let (head, _) = self.fraud_head(&program)?;
        let now = self.lez.now_ms()?;
        let (out, claims) = self.dry(&program, &head, |a| a.stake(&me, now))?;
        let amount = out.map_err(|e| format!("refused: {e:?}"))?;
        self.send_fraud(&program, &AttestationMessage::Stake { relayer: me, now, claims }, true, true, None)?;
        Ok(amount)
    }

    /// Start leaving: no new claims; the stake can be withdrawn once the
    /// delay has run and no claim of the account is pending.
    pub fn unstake(&self) -> Result<()> {
        let program = self.config.attestation()?;
        let me = self.config.account_id()?;
        let (head, _) = self.fraud_head(&program)?;
        let now = self.lez.now_ms()?;
        let (out, claims) = self.dry(&program, &head, |a| a.unstake(&me, now))?;
        out.map_err(|e| format!("refused: {e:?}"))?;
        self.send_fraud(&program, &AttestationMessage::Unstake { relayer: me, now, claims }, true, false, None)
    }

    /// Withdraw the stake back to the configured account. Returns the
    /// amount.
    pub fn withdraw(&self) -> Result<u128> {
        let program = self.config.attestation()?;
        let me = self.config.account_id()?;
        let (head, _) = self.fraud_head(&program)?;
        let now = self.lez.now_ms()?;
        let (out, claims) = self.dry(&program, &head, |a| a.withdraw(&me, now))?;
        let paid = out.map_err(|e| format!("refused: {e:?}"))?;
        let m = AttestationMessage::Withdraw { relayer: me, now, claims };
        self.send_fraud(&program, &m, false, false, Some(&paid))?;
        Ok(paid.total())
    }

    /// The configured account's cache claim of seed `key` on `program`,
    /// claiming it first if it has none standing.
    fn cache_claim(&self, duties: &mut Duties, program: &AccountId, key: &Hash) -> Result<ClaimId> {
        let known = duties.state.caches.iter().find(|(p, k, _)| p == program && k == key).map(|c| c.2);
        if let Some(id) = known {
            match self.rec::<WorkClaim>(program, &claim_key(&id), "claim")? {
                Some(_) => return Ok(id),
                None => duties.state.caches.retain(|(p, k, _)| !(p == program && k == key)),
            }
        }
        let me = self.config.account_id()?;
        let s = seed(key)?;
        let work = CacheWork { key: *key, commit: s.commit, steps: s.steps };
        let id = claim_id(&me, &Work::Cache { key: *key, commit: s.commit }, s.steps);
        if let Some(w) = self.rec::<WorkClaim>(program, &claim_key(&id), "claim")? {
            duties.state.caches.push((*program, *key, id));
            duties.remember(program, id, None, &w);
            duties.save()?;
            return Ok(id);
        }
        let (head, _) = self.fraud_head(program)?;
        let now = self.lez.now_ms()?;
        let (out, claims) = self.dry(program, &head, |a| a.claim_cache(&me, &work, &s.programs, &RandomX, now))?;
        out.map_err(|e| format!("cache claim refused: {e:?}"))?;
        let m = AttestationMessage::ClaimCache { claimant: me, now, work, programs: s.programs.clone(), claims };
        self.send_fraud(program, &m, true, false, None)?;
        duties.state.caches.push((*program, *key, id));
        duties.state.own.push(OwnClaim { id, program: *program, block: None, claimed_at: Some(now) });
        duties.save()?;
        Ok(id)
    }

    /// Where the configured account's next claims go on: its newest pending
    /// header claim that is still the node's block at its height, else the
    /// attestation's tip if the node has it, else the highest main-chain
    /// block the node agrees with (within the fork bound). `(height, hash,
    /// the claim to name as parent if pending)`. The account's claims that
    /// LEZ has past there and the duties do not are remembered first, and
    /// gone on from: claimed again, they would be refused (`ClaimExists`).
    fn claim_parent(
        &self,
        duties: &mut Duties,
        program: &AccountId,
        head: &AttestationHead,
    ) -> Result<(u64, Hash, Option<ClaimId>)> {
        let mut parent = self.remembered_parent(duties, program, head)?;
        let count = self.node.count()?;
        if !duties.recalled {
            self.recall(duties, program, CACHE_CLAIMS)?;
        }
        loop {
            let height = parent.0 + 1;
            let found = self.recall(duties, program, height)?;
            if found.is_empty() || height >= count {
                break;
            }
            let ours = self.node.hash_at(height)?;
            match found.into_iter().find(|(_, block)| *block == Some(ours)) {
                Some((id, _)) => parent = (height, ours, Some(id)),
                None => break,
            }
        }
        duties.recalled = true;
        Ok(parent)
    }

    /// Remember the account's pending claims that LEZ lists at `slot` (a height, or [`CACHE_CLAIMS`]) and the
    /// duties do not know: their ids and, for header claims, their blocks.
    fn recall(&self, duties: &mut Duties, program: &AccountId, slot: u64) -> Result<Vec<(ClaimId, Option<Hash>)>> {
        let me = self.config.account_id()?;
        let mut found = Vec::new();
        for id in self.rec::<Vec<ClaimId>>(program, &claims_at_key(slot), "index")?.unwrap_or_default() {
            if duties.state.own.iter().any(|c| c.id == id) {
                continue;
            }
            let Some(w) = self.rec::<WorkClaim>(program, &claim_key(&id), "claim")? else { continue };
            if w.claimant != me || w.state != ClaimState::Pending {
                continue;
            }
            let block = match w.work {
                Work::Header { block, .. } => Some(block),
                Work::Cache { .. } => None,
            };
            duties.remember(program, id, block.map(|b| (slot, b)), &w);
            found.push((id, block));
        }
        if !found.is_empty() {
            duties.save()?;
        }
        Ok(found)
    }

    /// [`Self::claim_parent`], from what the duties remember.
    fn remembered_parent(
        &self,
        duties: &Duties,
        program: &AccountId,
        head: &AttestationHead,
    ) -> Result<(u64, Hash, Option<ClaimId>)> {
        let mut own: Vec<&OwnClaim> =
            duties.state.own.iter().filter(|c| &c.program == program && c.block.is_some()).collect();
        own.sort_by_key(|c| std::cmp::Reverse(c.block.map(|b| b.0)));
        let tip = head.chain.tip;
        for c in own {
            let (h, block) = c.block.expect("a header claim");
            if h <= tip.height {
                break;
            }
            let pending = self.rec::<WorkClaim>(program, &claim_key(&c.id), "claim")?;
            if pending.is_some_and(|w| w.state == ClaimState::Pending) && self.node.hash_at(h)? == block {
                return Ok((h, block, Some(c.id)));
            }
        }
        let mut h = tip.height;
        let floor = tip.height.saturating_sub(head.chain.max_fork_depth).max(head.chain.base);
        loop {
            let ours = if h == tip.height { Some(tip.hash) } else { self.rec::<Hash>(program, &main_key(h), "main")? };
            if let Some(hash) = ours {
                if self.node.hash_at(h)? == hash {
                    return Ok((h, hash, None));
                }
            }
            if h <= floor {
                return Err("the node's chain and the attestation's share no block within the fork bound".into());
            }
            h -= 1;
        }
    }

    /// Claim the node's next headers on the configured attestation, as the
    /// configured account (staked), up to the config's batch in one
    /// `ClaimHeaders`, claiming the cache of their seed first if needed.
    /// Returns the heights claimed, `[from, to)`.
    pub fn relay_claims(&self, duties: &mut Duties) -> Result<(u64, u64)> {
        self.relay_claims_until(duties, u64::MAX)
    }

    /// [`Self::relay_claims`], claiming no height at or above `end`.
    fn relay_claims_until(&self, duties: &mut Duties, end: u64) -> Result<(u64, u64)> {
        let plan = self.relay_plan(duties).map_err(Stop::text)?;
        self.relay_claims_with(duties, &plan, end)
    }

    /// Where the claims go on and how far the node is ahead: what a batch is
    /// built on, read once (a pass uses it to choose between a batch and a
    /// catch-up, and then to claim). `Err` says why it cannot relay: the
    /// account is not staked, the attestation or the node cannot be read.
    fn relay_plan(&self, duties: &mut Duties) -> std::result::Result<RelayPlan, Stop> {
        let program = self.config.attestation().map_err(|e| Stop::Wait(Wait::new(WaitWhy::NoAttestation, e)))?;
        self.config.account_id().map_err(|e| Stop::Wait(Wait::new(WaitWhy::NoAccount, e)))?;
        let (head, _) = self.fraud_head(&program).map_err(read_stop)?;
        match self.own_stake(&program).map_err(read_stop)? {
            Some(Stake { status: StakeStatus::Active, .. }) => {}
            Some(Stake { status, .. }) => {
                return Err(Stop::Wait(Wait::new(
                    WaitWhy::StakeNotActive,
                    format!("the configured account's stake takes no new claims ({status:?})"),
                )));
            }
            None => {
                return Err(Stop::Wait(Wait::new(
                    WaitWhy::NotStaked,
                    "the configured account is not staked on the attestation (call stake)",
                )));
            }
        }
        let parent = self.claim_parent(duties, &program, &head).map_err(read_stop)?;
        let count = self.node.count().map_err(read_stop)?;
        let batch = match self.config.batch {
            0 => DEFAULT_BATCH,
            b => b.min(MAX_BATCH),
        };
        Ok(RelayPlan { parent, count, batch })
    }

    /// Claim the next batch of a plan ([`Self::relay_plan`]), no height at or
    /// above `end`. The heights claimed, `[from, to)`.
    fn relay_claims_with(&self, duties: &mut Duties, plan: &RelayPlan, end: u64) -> Result<(u64, u64)> {
        let program = self.config.attestation()?;
        let me = self.config.account_id()?;
        let (parent_height, parent_hash, mut parent_claim) = plan.parent;
        let from = parent_height + 1;
        let to = plan.count.min(end).min(from.saturating_add(plan.batch)).max(from);
        if from == to {
            return Ok((from, to));
        }
        // What the node has, from the parent on: each header's block, linked
        // to the one before, with the cache claim of its seed.
        let mut pending = Vec::new();
        let mut prev = parent_hash;
        // The cache claim of the seed the last header had: the headers of a
        // batch share one but at an epoch's edge, and a claim read once stands.
        let mut caches: Option<(Hash, ClaimId)> = None;
        for height in from..to {
            let block = self.node.block(height)?;
            let tx_root = block.tx_root()?;
            let tx_count = block.tx_hashes.len() as u64;
            let hashed = hash_block(&block.header, &tx_root, tx_count).map_err(|e| format!("block {height}: {e:?}"))?;
            if hashed.header.previous != prev {
                // The node reorganized under us: stop at what links.
                break;
            }
            let key = self.node.hash_at(seed_height(height))?;
            let cache = match caches {
                Some((k, id)) if k == key => id,
                _ => {
                    let id = self.cache_claim(duties, &program, &key)?;
                    caches = Some((key, id));
                    id
                }
            };
            prev = hashed.hash;
            pending.push((height, block.header, tx_root, tx_count, hashed, cache, seed(&key)?));
        }
        // Each header's RandomX hash, about a second of CPU apiece: a batch
        // is hashed on all the cores, not one header after another (the
        // transaction that follows waits for it, and so does the next).
        let hashes: Vec<(Hash, u64)> = std::thread::scope(|scope| {
            let workers: Vec<_> = pending
                .iter()
                .map(|p| {
                    let (seed, hashed) = (&p.6, &p.4);
                    scope.spawn(move || true_hash(seed, &hashed.pow_blob))
                })
                .collect();
            workers.into_iter().map(|w| w.join().expect("a RandomX run does not panic")).collect()
        });
        let mut headers = Vec::new();
        let mut blocks = Vec::new();
        for ((height, header, tx_root, tx_count, hashed, cache, _), (r, steps)) in pending.into_iter().zip(hashes) {
            let work = HeaderWork { r, steps, cache, parent: parent_claim };
            let id = claim_id(&me, &Work::Header { block: hashed.hash, parent: parent_claim, cache, r }, steps);
            headers.push(ClaimedHeader { header, tx_root, tx_count, work });
            blocks.push((id, height, hashed.hash));
            parent_claim = Some(id);
        }
        if headers.is_empty() {
            return Ok((from, from));
        }
        let (head, _) = self.fraud_head(&program)?;
        let now = self.lez.now_ms()?;
        let (out, claims) = self.dry(&program, &head, |a| a.claim_headers(&me, &headers, now))?;
        let ids = out.map_err(|e| format!("claims refused: {e:?}"))?;
        if ids != blocks.iter().map(|b| b.0).collect::<Vec<_>>() {
            return Err("the claims' ids are not the ones computed".into());
        }
        let n = headers.len() as u64;
        let m = AttestationMessage::ClaimHeaders { claimant: me, now, headers, claims };
        self.send_fraud(&program, &m, true, false, None)?;
        for (id, height, hash) in blocks {
            duties.state.own.push(OwnClaim { id, program, block: Some((height, hash)), claimed_at: Some(now) });
        }
        duties.save()?;
        Ok((from, from + n))
    }

    /// Push the node's headers the configured attestation lacks, from its
    /// tip (or, on a `FraudProof` attestation, the account's newest pending
    /// claim on the node's chain) up to `to_height` (capped at the node's
    /// tip), then stop: as `ClaimHeaders` in the config's batches on a
    /// `FraudProof` attestation (the account must be staked; finalizing
    /// is left to the duties' `FinalizeAll` once the windows run), as
    /// `Submit` on an `Unchecked` one. Returns the heights pushed, `[from,
    /// to)`; empty if none was missing.
    pub fn push_headers(&self, duties: &mut Duties, to_height: u64) -> Result<(u64, u64)> {
        self.push_headers_with(duties, to_height, &mut NoObserver)
    }

    /// [`Self::push_headers`], telling `obs` the plan, each transaction sent
    /// and the duties as they stand after it, and stopping when it says so
    /// (after the transaction in flight): the heights pushed so far.
    pub fn push_headers_with(
        &self,
        duties: &mut Duties,
        to_height: u64,
        obs: &mut dyn PushObserver,
    ) -> Result<(u64, u64)> {
        let program = self.config.attestation()?;
        let end = to_height.saturating_add(1).min(self.node.count()?);
        if let PowMode::Unchecked = self.head(&program)?.config.pow {
            let from = self.tip_height()? + 1;
            let to = end.max(from);
            obs.planned(from, to - from);
            let mut done = from;
            for height in from..to {
                obs.wait_turn();
                if obs.stop() {
                    break;
                }
                self.submit_header(height).map_err(|e| format!("header {height}: {e}"))?;
                done = height + 1;
                obs.sent(done);
            }
            return Ok((from, done));
        }
        // Where the claims go on from, and whether the account may make them.
        let (head, _) = self.fraud_head(&program)?;
        match self.own_stake(&program)? {
            Some(Stake { status: StakeStatus::Active, .. }) => {}
            _ => return Err("the configured account is not staked on the attestation (call stake)".into()),
        }
        let first = self.claim_parent(duties, &program, &head)?.0 + 1;
        obs.planned(first, end.saturating_sub(first));
        let (mut from, mut to) = (first, first);
        let mut first_step = true;
        while to < end {
            obs.wait_turn();
            if obs.stop() {
                break;
            }
            let step = self.relay_claims_until(duties, end);
            obs.synced(duties);
            let (f, t) = step?;
            if first_step {
                from = f;
                to = f;
                first_step = false;
            }
            if f == t {
                break;
            }
            to = t;
            obs.sent(to);
            // A catch-up finalizes between its transactions, as the one
            // sender of the account's transactions: a failure here is the
            // next step's to meet (it reads the same records).
            if obs.finalizing() {
                obs.wait_turn();
                if let Err(e) = self.finalize_claims(duties) {
                    eprintln!("monero_attestation_module: push: finalize: {e}");
                }
                obs.synced(duties);
            }
        }
        Ok((from, to))
    }

    /// Finalize the configured account's claims on the configured
    /// attestation whose windows have run, in one `FinalizeAll` (at most
    /// the note's batch, [`FINALIZE_BATCH`] to begin with, the oldest first),
    /// and forget those no longer pending. Returns how many it finalized. It
    /// tries only the claims the duties know to be past their windows (what
    /// the passes last read of them, or when they were claimed): the others
    /// cannot be finalized yet, and are not read here.
    ///
    /// A `FinalizeAll` that the wallet refuses for want of cycles is sent
    /// again, in the same pass, with half the claims, down to one
    /// ([`finalize_in_steps`]); the size that went through is where the next
    /// pass starts. A failure is kept in `duties.state.finalize`, for
    /// `push_status` (`autoRelay.finalize`), until a finalizing goes through.
    pub fn finalize_claims(&self, duties: &mut Duties) -> Result<usize> {
        let program = self.config.attestation()?;
        let (head, p) = self.fraud_head(&program)?;
        let now = self.lez.now_ms()?;
        let mut mine: Vec<OwnClaim> = duties
            .state
            .own
            .iter()
            .filter(|c| c.program == program && window_run(c, duties.seen.get(&c.id), now, p.challenge_window))
            .cloned()
            .collect();
        mine.sort_by_key(|c| c.block.map_or(0, |b| b.0 + 1));
        mine.truncate(duties.state.finalize.batch());
        let candidates: Vec<ClaimId> = mine.iter().map(|c| c.id).collect();
        // The dry runs read the same records: the later ones read none.
        let memo = RefCell::new(BTreeMap::new());
        let (ready, _) = self.dry_memo(&program, &head, &memo, |a| {
            candidates.iter().filter(|id| a.finalize(id, now).is_ok()).copied().collect::<Vec<_>>()
        })?;
        if ready.is_empty() {
            duties.state.finalize.failing = None;
            return Ok(0);
        }
        let mut note = duties.state.finalize.clone();
        let sent = finalize_in_steps(&mut note, &ready, |ids| {
            let (out, claims) = self.dry_memo(&program, &head, &memo, |a| a.finalize_all(ids, now))?;
            let done = out.map_err(|e| format!("finalizing refused: {e:?}"))?;
            let m = AttestationMessage::FinalizeAll { now, ids: ids.to_vec(), claims };
            self.send_fraud(&program, &m, false, false, None)?;
            Ok(done)
        });
        let (n, done) = match sent {
            Ok(sent) => sent,
            Err(e) => {
                note.failed(e.clone(), ready.len(), crate::jobs::wall_ms());
                duties.state.finalize = note;
                return Err(e);
            }
        };
        duties.state.finalize = note;
        let sent = &ready[..n];
        duties.state.own.retain(|c| !sent.contains(&c.id));
        for id in sent {
            duties.seen.remove(id);
        }
        duties.save()?;
        Ok(done.iter().filter(|f| !matches!(f, Finalized::Stale)).count())
    }

    /// The true run of `claim`'s work, kept for its disputes.
    fn true_run<'d>(
        &self,
        duties: &'d mut Duties,
        program: &AccountId,
        claim: &WorkClaim,
        id: &ClaimId,
    ) -> Result<&'d mut TrueRun> {
        if !duties.runs.contains_key(id) {
            let run = match claim.work {
                Work::Cache { key, .. } => {
                    TrueRun { run: Run::cache(&key).ok_or("RandomX: bad seed key")?, cache: true }
                }
                Work::Header { block, .. } => {
                    let b: PendingBlock =
                        self.rec(program, &pending_key(&block), "pending block")?.ok_or("the claimed block is gone")?;
                    let blob = hash_block(&b.header, &b.tx_root, b.tx_count).map_err(|e| format!("{e:?}"))?.pow_blob;
                    TrueRun { run: Run::hash(seed(&b.seed)?.sealed.clone(), &blob), cache: false }
                }
            };
            duties.runs.insert(*id, run);
        }
        Ok(duties.runs.get_mut(id).expect("inserted"))
    }

    /// Answer every dispute on the configured account's claims on the
    /// configured attestation: bisect from its own run, give the last step's
    /// witness, and claim the bond of a challenger past its deadline.
    pub fn defend(&self, duties: &mut Duties) -> Result<Vec<DutyEvent>> {
        let (_, p) = self.fraud_head(&self.config.attestation()?)?;
        self.defend_pass(duties, true, p.challenge_window, usize::MAX)
    }

    /// [`MoneroAttestation::defend`], sending (`act`) or only reading: a
    /// dispute's state is kept, and the move it awaits ([`Due`]) noted,
    /// without a transaction. It reads at most `reads` of the account's
    /// claims, those that can still change, the most urgent and the least
    /// recently read first ([`why_read`]): a claim seen final is forgotten,
    /// one whose window ran undisturbed is not read again.
    fn defend_pass(&self, duties: &mut Duties, act: bool, window: u64, reads: usize) -> Result<Vec<DutyEvent>> {
        let program = self.config.attestation()?;
        let me = self.config.account_id()?;
        let now = self.lez.now_ms()?;
        let mut events = Vec::new();
        let mut due: Vec<(Why, u64, OwnClaim)> = duties
            .state
            .own
            .iter()
            .filter(|c| c.program == program)
            .filter_map(|c| why_read(c, duties.seen.get(&c.id), now, window).map(|(why, last)| (why, last, c.clone())))
            .collect();
        due.sort_by_key(|(why, last, _)| (*why, *last));
        due.truncate(reads);
        let mut forgotten = BTreeSet::new();
        for (_, _, c) in due {
            let claim = match self.rec::<WorkClaim>(&program, &claim_key(&c.id), "claim")? {
                Some(w) if w.state == ClaimState::Pending => w,
                Some(_) => {
                    forgotten.insert(c.id);
                    continue;
                }
                None => {
                    let s = duties.seen.entry(c.id).or_insert(Seen {
                        at: now,
                        clock: ChallengeClock { elapsed: 0, running_since: None },
                        open: 0,
                        gone: 0,
                    });
                    s.at = now;
                    s.gone += 1;
                    if s.gone >= 2 {
                        forgotten.insert(c.id);
                    }
                    continue;
                }
            };
            duties.seen.insert(c.id, Seen { at: now, clock: claim.clock, open: claim.open, gone: 0 });
            if claim.open == 0 || claim.claimant != me {
                continue;
            }
            let challengers: Vec<AccountId> =
                self.rec(&program, &challengers_key(&c.id), "challengers")?.unwrap_or_default();
            for ch in challengers {
                let id = (c.id, ch);
                if duties.entry(&id).is_none() {
                    duties.state.disputes.push(DisputeEntry {
                        program,
                        claim: c.id,
                        challenger: ch,
                        role: Role::Claimant,
                        outcome: Outcome::Open,
                        rounds: 0,
                        last: None,
                        block: c.block,
                        reason: None,
                        note: "challenged".into(),
                        due: None,
                    });
                    events.push(DutyEvent::DisputeChanged(self.dispute_json(duties, &id)?));
                }
            }
        }
        if !forgotten.is_empty() {
            duties.state.own.retain(|c| !forgotten.contains(&c.id));
            for id in &forgotten {
                duties.seen.remove(id);
            }
            duties.save()?;
        }
        // Each open dispute as claimant.
        let open: Vec<DisputeId> = duties
            .state
            .disputes
            .iter()
            .filter(|d| d.program == program && d.role == Role::Claimant && d.outcome == Outcome::Open)
            .map(DisputeEntry::id)
            .collect();
        for id in open {
            if self.defend_one(duties, &program, &id, act)?.changed {
                duties.save()?;
                events.push(DutyEvent::DisputeChanged(self.dispute_json(duties, &id)?));
            }
        }
        Ok(events)
    }

    /// One move in dispute `id` on a claim of the configured account's, if
    /// one is due: sent if `act`, else only noted in the entry's `due`.
    fn defend_one(&self, duties: &mut Duties, program: &AccountId, id: &DisputeId, act: bool) -> Result<Step> {
        let before = duties.entry(id).and_then(|e| e.due.take());
        let step = self.defend_move(duties, program, id, act)?;
        let after = duties.entry(id).and_then(|e| e.due);
        Ok(Step { changed: step.changed || before != after, ..step })
    }

    fn defend_move(&self, duties: &mut Duties, program: &AccountId, id: &DisputeId, act: bool) -> Result<Step> {
        let me = self.config.account_id()?;
        let d: Option<Dispute> = self.rec(program, &dispute_key(id), "dispute")?;
        let Some(d) = d else { return Ok(Step { changed: self.settled(duties, program, id)?, sent: None }) };
        let changed = duties.entry(id).expect("known").last.as_ref() != Some(&d);
        duties.entry(id).expect("known").last = Some(d.clone());
        let (head, p) = self.fraud_head(program)?;
        let now = self.lez.now_ms()?;
        match d.turn {
            Party::Claimant if now <= d.deadline => {
                let kind = if d.hi - d.lo >= 2 { MoveKind::Bisect } else { MoveKind::OneStep };
                if !act {
                    duties.entry(id).expect("known").due = Some(Due { kind, deadline: Some(d.deadline) });
                    return Ok(Step { changed, sent: None });
                }
                let claim: WorkClaim = self.rec(program, &claim_key(&id.0), "claim")?.ok_or("the claim is gone")?;
                let run = self.true_run(duties, program, &claim, &id.0)?;
                if kind == MoveKind::Bisect {
                    let parts = d.parts(p.split);
                    let points = d.points(parts);
                    let roots: Vec<Hash> = points[1..parts as usize].iter().map(|&s| run.root_at(s)).collect();
                    let (out, claims) = self.dry(program, &head, |a| a.bisect(&me, id, roots.clone(), now))?;
                    out.map_err(|e| format!("bisect refused: {e:?}"))?;
                    let m = AttestationMessage::Bisect { caller: me, now, dispute: *id, roots, claims };
                    self.send_fraud(program, &m, true, false, None)?;
                    let e = duties.entry(id).expect("known");
                    e.rounds += 1;
                    e.note = format!("bisected [{}, {}] into {parts}", d.lo, d.hi);
                } else {
                    let witness = run.run.witness_at(d.lo);
                    let (out, claims) = self.dry(program, &head, |a| a.one_step(&me, id, &witness, &RandomX, now))?;
                    let paid = out.map_err(|e| format!("one-step refused: {e:?}"))?;
                    let m = AttestationMessage::OneStep { caller: me, now, dispute: *id, witness, claims };
                    self.send_fraud(program, &m, true, false, Some(&paid))?;
                    self.settled(duties, program, id)?;
                }
                Ok(Step { changed: true, sent: Some(kind) })
            }
            Party::Challenger if now > d.deadline => {
                if !act {
                    duties.entry(id).expect("known").due = Some(Due { kind: MoveKind::ClaimBond, deadline: None });
                    return Ok(Step { changed, sent: None });
                }
                let (out, claims) = self.dry(program, &head, |a| a.timeout(id, now))?;
                let paid = out.map_err(|e| format!("timeout refused: {e:?}"))?;
                let m = AttestationMessage::Timeout { now, dispute: *id, claims };
                self.send_fraud(program, &m, false, false, Some(&paid))?;
                self.settled(duties, program, id)?;
                duties.entry(id).expect("known").note = "won: the challenger missed its deadline".into();
                Ok(Step { changed: true, sent: Some(MoveKind::ClaimBond) })
            }
            _ => Ok(Step { changed, sent: None }),
        }
    }

    /// Record how dispute `id`, no longer open, ended: by the claim's
    /// fate (rejected, or standing or closed by another dispute or a drop).
    fn settled(&self, duties: &mut Duties, program: &AccountId, id: &DisputeId) -> Result<bool> {
        if self.rec::<Dispute>(program, &dispute_key(id), "dispute")?.is_some() {
            return Ok(false);
        }
        let rejected = self.rec::<Closed>(program, &closed_key(&id.0), "closed")? == Some(Closed::Rejected);
        let e = duties.entry(id).expect("known");
        let (outcome, note) = match (e.role, rejected) {
            (Role::Claimant, true) => (Outcome::Lost, "lost: the claim was rejected and the stake slashed"),
            (Role::Claimant, false) => (Outcome::Won, "won: the challenger's bond is ours"),
            (Role::Challenger, true) => (Outcome::Won, "won: the claim was rejected and its relayer slashed"),
            (Role::Challenger, false) => (Outcome::Lost, "lost: the claimant proved its step"),
        };
        if e.outcome == Outcome::Open {
            e.outcome = outcome;
            e.note = note.into();
        }
        e.last = None;
        duties.runs.remove(&id.0);
        Ok(true)
    }

    /// Challenge `claim` on attestation `program` (the configured one), as
    /// the configured account, posting the challenger's bond: refused unless
    /// the module finds the claim false ([`MoneroAttestation::suspicious`]).
    /// From then on [`MoneroAttestation::play`] plays it to the end; a
    /// missed round loses the bond.
    pub fn challenge(&self, duties: &mut Duties, program: &AccountId, claim: &ClaimId) -> Result<DutyEvent> {
        if *program != self.config.attestation()? {
            return Err("only the configured attestation can be challenged".into());
        }
        let me = self.config.account_id()?;
        let (head, _) = self.fraud_head(program)?;
        let w: WorkClaim = self.rec(program, &claim_key(claim), "claim")?.ok_or("no such pending claim")?;
        if w.state != ClaimState::Pending {
            return Err("the claim is final".into());
        }
        let reason = match self.verdict(program, claim, &w)? {
            Verdict::Wrong(r @ (Reason::InvalidPow | Reason::InvalidCache)) => r,
            Verdict::Wrong(Reason::ForgedCache) => {
                return Err("the claim relies on a forged cache claim: challenge that one".into())
            }
            Verdict::Wrong(Reason::NotOnMainChain) => {
                return Err(
                    "the header's proof of work is valid: a fraud proof cannot show it is off the main chain".into()
                )
            }
            Verdict::Fine => return Err("the module finds this claim true: a challenge would lose the bond".into()),
        };
        let now = self.lez.now_ms()?;
        let (out, claims) = self.dry(program, &head, |a| a.challenge(&me, claim, &RandomX, now))?;
        let id = out.map_err(|e| format!("challenge refused: {e:?}"))?;
        let m = AttestationMessage::Challenge { challenger: me, now, claim: *claim, claims };
        self.send_fraud(program, &m, true, true, None)?;
        let block = match w.work {
            Work::Header { block, .. } => self
                .rec::<PendingBlock>(program, &pending_key(&block), "pending block")?
                .map(|b| (b.entry.height, block)),
            Work::Cache { .. } => None,
        };
        duties.state.disputes.retain(|d| d.id() != id);
        duties.state.disputes.push(DisputeEntry {
            program: *program,
            claim: *claim,
            challenger: me,
            role: Role::Challenger,
            outcome: Outcome::Open,
            rounds: 0,
            last: None,
            block,
            reason: Some(serde_json::to_value(reason).map_err(|e| e.to_string())?.as_str().unwrap_or("").into()),
            note: "challenged: the bond is posted".into(),
            due: None,
        });
        duties.save()?;
        Ok(DutyEvent::DisputeChanged(self.dispute_json(duties, &id)?))
    }

    /// Play every open dispute the configured account started on the
    /// configured attestation: choose the part where the claimant's roots
    /// first leave its own run, claim the win when the claimant misses a
    /// deadline, and take the bond back when the claim closed first.
    pub fn play(&self, duties: &mut Duties) -> Result<Vec<DutyEvent>> {
        self.play_pass(duties, true)
    }

    /// [`MoneroAttestation::play`], sending (`act`) or only reading.
    fn play_pass(&self, duties: &mut Duties, act: bool) -> Result<Vec<DutyEvent>> {
        let program = self.config.attestation()?;
        let open: Vec<DisputeId> = duties
            .state
            .disputes
            .iter()
            .filter(|d| d.program == program && d.role == Role::Challenger && d.outcome == Outcome::Open)
            .map(DisputeEntry::id)
            .collect();
        let mut events = Vec::new();
        for id in open {
            if self.play_one(duties, &program, &id, act)?.changed {
                duties.save()?;
                events.push(DutyEvent::DisputeChanged(self.dispute_json(duties, &id)?));
            }
        }
        Ok(events)
    }

    /// One move in dispute `id` the configured account started, if one is
    /// due: sent if `act`, else only noted in the entry's `due`.
    fn play_one(&self, duties: &mut Duties, program: &AccountId, id: &DisputeId, act: bool) -> Result<Step> {
        let before = duties.entry(id).and_then(|e| e.due.take());
        let step = self.play_move(duties, program, id, act)?;
        let after = duties.entry(id).and_then(|e| e.due);
        Ok(Step { changed: step.changed || before != after, ..step })
    }

    fn play_move(&self, duties: &mut Duties, program: &AccountId, id: &DisputeId, act: bool) -> Result<Step> {
        let me = self.config.account_id()?;
        let d: Option<Dispute> = self.rec(program, &dispute_key(id), "dispute")?;
        let Some(d) = d else { return Ok(Step { changed: self.settled(duties, program, id)?, sent: None }) };
        let changed = duties.entry(id).expect("known").last.as_ref() != Some(&d);
        duties.entry(id).expect("known").last = Some(d.clone());
        let (head, p) = self.fraud_head(program)?;
        let now = self.lez.now_ms()?;
        let claim: Option<WorkClaim> = self.rec(program, &claim_key(&id.0), "claim")?;
        let Some(claim) = claim.filter(|c| c.state == ClaimState::Pending) else {
            // Closed by another dispute or a drop: the bond comes back.
            if !act {
                duties.entry(id).expect("known").due = Some(Due { kind: MoveKind::Close, deadline: None });
                return Ok(Step { changed, sent: None });
            }
            let (out, claims) = self.dry(program, &head, |a| a.close_dispute(id))?;
            let paid = out.map_err(|e| format!("closing refused: {e:?}"))?;
            let m = AttestationMessage::CloseDispute { dispute: *id, claims };
            self.send_fraud(program, &m, false, false, Some(&paid))?;
            let e = duties.entry(id).expect("known");
            e.outcome = Outcome::Closed;
            e.last = None;
            e.note = "the claim closed first: the bond came back".into();
            duties.runs.remove(&id.0);
            return Ok(Step { changed: true, sent: Some(MoveKind::Close) });
        };
        match d.turn {
            Party::Challenger if now <= d.deadline => {
                if !act {
                    duties.entry(id).expect("known").due =
                        Some(Due { kind: MoveKind::Choose, deadline: Some(d.deadline) });
                    return Ok(Step { changed, sent: None });
                }
                let parts = d.parts(p.split);
                let points = d.points(parts);
                let run = self.true_run(duties, program, &claim, &id.0)?;
                let theirs = |j: usize| if j + 1 == parts as usize { d.hi_root } else { d.roots[j] };
                let mut index = parts - 1;
                for j in 0..parts as usize {
                    if run.root_at(points[j + 1]) != theirs(j) {
                        index = j as u64;
                        break;
                    }
                }
                let (out, claims) = self.dry(program, &head, |a| a.choose(&me, id, index, now))?;
                out.map_err(|e| format!("choice refused: {e:?}"))?;
                let m = AttestationMessage::Choose { caller: me, now, dispute: *id, index, claims };
                self.send_fraud(program, &m, true, false, None)?;
                let (lo, hi) = (points[index as usize], points[index as usize + 1]);
                run.narrowed(lo, hi);
                let e = duties.entry(id).expect("known");
                e.rounds += 1;
                e.note = format!("chose [{lo}, {hi}]");
                Ok(Step { changed: true, sent: Some(MoveKind::Choose) })
            }
            Party::Claimant if now > d.deadline => {
                if !act {
                    duties.entry(id).expect("known").due = Some(Due { kind: MoveKind::ClaimWin, deadline: None });
                    return Ok(Step { changed, sent: None });
                }
                let (out, claims) = self.dry(program, &head, |a| a.timeout(id, now))?;
                let paid = out.map_err(|e| format!("timeout refused: {e:?}"))?;
                let m = AttestationMessage::Timeout { now, dispute: *id, claims };
                self.send_fraud(program, &m, false, false, Some(&paid))?;
                self.settled(duties, program, id)?;
                duties.entry(id).expect("known").note = "won: the claimant missed its deadline".into();
                Ok(Step { changed: true, sent: Some(MoveKind::ClaimWin) })
            }
            Party::Challenger => {
                let e = duties.entry(id).expect("known");
                let note = "missed the deadline: the claimant can claim the bond";
                let missed = e.note != note;
                e.note = note.into();
                Ok(Step { changed: changed || missed, sent: None })
            }
            Party::Claimant => Ok(Step { changed, sent: None }),
        }
    }

    /// Read every dispute the configured account is party to on the
    /// configured attestation, sending nothing: new challenges of its
    /// claims are recorded, each dispute's state is kept, and the move each
    /// awaits is noted ([`Due`], in `awaiting`). What a pass without
    /// `auto_defend` does instead of [`MoneroAttestation::defend`] and
    /// [`MoneroAttestation::play`].
    pub fn refresh(&self, duties: &mut Duties) -> Result<Vec<DutyEvent>> {
        let (_, p) = self.fraud_head(&self.config.attestation()?)?;
        self.refresh_pass(duties, p.challenge_window, usize::MAX)
    }

    fn refresh_pass(&self, duties: &mut Duties, window: u64, reads: usize) -> Result<Vec<DutyEvent>> {
        let mut events = self.defend_pass(duties, false, window, reads)?;
        events.extend(self.play_pass(duties, false)?);
        Ok(events)
    }

    /// Make the next move in the dispute on `claim` (on the configured
    /// attestation `program`), as the configured account: one transaction.
    /// `challenger` names the dispute if the claim has several (empty: the
    /// only open one). A person's call: nothing else sends a dispute's
    /// moves unless `auto_defend` is on. Refused if no move is due.
    pub fn respond(
        &self,
        duties: &mut Duties,
        program: &AccountId,
        claim: &ClaimId,
        challenger: Option<&AccountId>,
    ) -> Result<(MoveKind, DutyEvent)> {
        if *program != self.config.attestation()? {
            return Err("only the configured attestation's disputes can be answered".into());
        }
        let open: Vec<(DisputeId, Role)> = duties
            .state
            .disputes
            .iter()
            .filter(|d| {
                &d.program == program
                    && &d.claim == claim
                    && d.outcome == Outcome::Open
                    && challenger.is_none_or(|c| &d.challenger == c)
            })
            .map(|d| (d.id(), d.role))
            .collect();
        let (id, role) = match open.as_slice() {
            [] => return Err("no open dispute of this module's on that claim".into()),
            [one] => *one,
            _ => return Err("the claim has several disputes: name the challenger".into()),
        };
        let step = match role {
            Role::Claimant => self.defend_one(duties, program, &id, true)?,
            Role::Challenger => self.play_one(duties, program, &id, true)?,
        };
        if step.changed {
            duties.save()?;
        }
        let Some(kind) = step.sent else {
            let e = duties.entry(&id).expect("known");
            return Err(format!("no move is due in this dispute now ({})", e.note));
        };
        Ok((kind, DutyEvent::DisputeChanged(self.dispute_json(duties, &id)?)))
    }

    /// The open disputes that await a move from the configured account, as
    /// the last pass left them: each as `dispute_status` gives it, with
    /// `move` (`bisect`, `one_step`, `choose`, `claim_bond`, `claim_win` or
    /// `close`), `deadline` (until when the move can be made without
    /// forfeiting; null for a claim on the other party's missed deadline),
    /// `now` and `timeLeft` (ms, on the attestation's clock) and `account`,
    /// the account that would sign.
    pub fn awaiting(&self, duties: &Duties) -> Result<Value> {
        let now = self.lez.now_ms().ok();
        let mut out = Vec::new();
        for e in &duties.state.disputes {
            let Some(due) = e.due.filter(|_| e.outcome == Outcome::Open) else { continue };
            let mut v = self.dispute_json(duties, &e.id())?;
            v["deadline"] = json!(due.deadline);
            v["now"] = json!(now);
            v["timeLeft"] = json!(due.deadline.zip(now).map(|(d, n)| d.saturating_sub(n)));
            v["account"] = json!(self.config.account);
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    /// What detection makes of `claim` (pending on `program`), computed
    /// once.
    fn verdict(&self, program: &AccountId, id: &ClaimId, claim: &WorkClaim) -> Result<Verdict> {
        if let Some(v) = verdicts().lock().map_err(|e| e.to_string())?.get(id) {
            if *v != Verdict::Wrong(Reason::NotOnMainChain) {
                return Ok(*v);
            }
        }
        let v = match claim.work {
            Work::Cache { key, commit } => {
                let s = seed(&key)?;
                if commit != s.commit || claim.steps < s.steps {
                    Verdict::Wrong(Reason::InvalidCache)
                } else {
                    Verdict::Fine
                }
            }
            Work::Header { block, cache, r, .. } => {
                let b: PendingBlock =
                    self.rec(program, &pending_key(&block), "pending block")?.ok_or("the claimed block is gone")?;
                let s = seed(&b.seed)?;
                let cache_commit = match self.rec::<WorkClaim>(program, &claim_key(&cache), "claim")? {
                    Some(WorkClaim { work: Work::Cache { commit, .. }, .. }) => Some(commit),
                    _ => None,
                };
                if cache_commit.is_some_and(|c| c != s.commit) {
                    Verdict::Wrong(Reason::ForgedCache)
                } else {
                    let blob = hash_block(&b.header, &b.tx_root, b.tx_count).map_err(|e| format!("{e:?}"))?.pow_blob;
                    let (true_r, steps) = true_hash(&s, &blob);
                    if r != true_r || claim.steps < steps {
                        Verdict::Wrong(Reason::InvalidPow)
                    } else if self.node.count()? > b.entry.height && self.node.hash_at(b.entry.height)? != block {
                        Verdict::Wrong(Reason::NotOnMainChain)
                    } else {
                        Verdict::Fine
                    }
                }
            }
        };
        verdicts().lock().map_err(|e| e.to_string())?.insert(*id, v);
        Ok(v)
    }

    /// The pending claims of attestation `program` the module finds wrong:
    /// each header claim within the fork bound below the tip and every one
    /// above, and every cache claim, checked against RandomX and the node.
    pub fn suspicious(&self, program: &AccountId) -> Result<Vec<Suspicious>> {
        self.scan(program, &BTreeSet::new(), usize::MAX, &mut None)
    }

    /// [`MoneroAttestation::suspicious`], a part of it: at most `reads`
    /// index reads (the cache claims', then one a height; at least one), going
    /// on from `cursor`, the height the last part stopped at (none: from the
    /// start), which it leaves where this part stops (none when the round is
    /// complete). A claim in `skip` is not checked (the account's own), and
    /// neither is one found true before (a claim never changes): what a part
    /// reads of a claim is the claim, once, until it is checked.
    fn scan(
        &self,
        program: &AccountId,
        skip: &BTreeSet<ClaimId>,
        reads: usize,
        cursor: &mut Option<u64>,
    ) -> Result<Vec<Suspicious>> {
        let (head, p) = self.fraud_head(program)?;
        let now = self.lez.now_ms()?;
        let tip = head.chain.tip.height;
        let floor = tip.saturating_sub(head.chain.max_fork_depth).max(head.chain.base);
        let mut left = reads.max(1);
        let mut out = Vec::new();
        let mut h = match *cursor {
            Some(c) if c >= floor => c,
            _ => {
                left -= 1;
                let ids: Vec<ClaimId> = self.rec(program, &claims_at_key(CACHE_CLAIMS), "index")?.unwrap_or_default();
                self.check_claims(program, &p, now, skip, &ids, &mut out)?;
                floor
            }
        };
        *cursor = loop {
            if left == 0 {
                break Some(h);
            }
            left -= 1;
            let at: Vec<ClaimId> = self.rec(program, &claims_at_key(h), "index")?.unwrap_or_default();
            if h > tip && at.is_empty() {
                break None;
            }
            self.check_claims(program, &p, now, skip, &at, &mut out)?;
            h += 1;
        };
        Ok(out)
    }

    /// The claims among `ids` the module finds wrong, added to `out`.
    fn check_claims(
        &self,
        program: &AccountId,
        p: &FraudProofParams,
        now: u64,
        skip: &BTreeSet<ClaimId>,
        ids: &[ClaimId],
        out: &mut Vec<Suspicious>,
    ) -> Result<()> {
        for id in ids {
            if skip.contains(id) || verdicts().lock().map_err(|e| e.to_string())?.get(id) == Some(&Verdict::Fine) {
                continue;
            }
            let id = *id;
            let Some(w) = self.rec::<WorkClaim>(program, &claim_key(&id), "claim")? else { continue };
            if w.state != ClaimState::Pending {
                continue;
            }
            let Verdict::Wrong(reason) = self.verdict(program, &id, &w)? else { continue };
            let (block, target) = match w.work {
                Work::Header { block, cache, .. } => {
                    let height = self.rec::<PendingBlock>(program, &pending_key(&block), "pending block")?;
                    let target = match reason {
                        Reason::ForgedCache => Some(cache),
                        Reason::NotOnMainChain => None,
                        _ => Some(id),
                    };
                    (height.map(|b| (b.entry.height, block)), target)
                }
                Work::Cache { .. } => (None, Some(id)),
            };
            let window_ends_at = w
                .clock
                .running_since
                .map(|_| now.saturating_add(p.challenge_window.saturating_sub(w.clock.elapsed_at(now))));
            let challengers = if w.open > 0 {
                self.rec(program, &challengers_key(&id), "challengers")?.unwrap_or_default()
            } else {
                Vec::new()
            };
            out.push(Suspicious {
                program: *program,
                claim: id,
                block,
                relayer: w.claimant,
                reason,
                target,
                window_ends_at,
                challenge_bond: p.challenger_bond,
                challengers,
            });
        }
        Ok(())
    }

    /// [`MoneroAttestation::suspicious`] on the configured attestation,
    /// with a `FraudDetected` event for each claim not announced before. The
    /// account's own claims are not checked (the module made them from its
    /// node's blocks).
    pub fn watch(&self, duties: &mut Duties) -> Result<(Vec<Suspicious>, Vec<DutyEvent>)> {
        self.watch_part(duties, usize::MAX)
    }

    /// [`MoneroAttestation::watch`] for at most `reads` index reads: the
    /// next part of the round, going on where the last stopped. The claims
    /// returned are those of the part.
    fn watch_part(&self, duties: &mut Duties, reads: usize) -> Result<(Vec<Suspicious>, Vec<DutyEvent>)> {
        let program = self.config.attestation()?;
        let own: BTreeSet<ClaimId> = duties.state.own.iter().map(|c| c.id).collect();
        let found = self.scan(&program, &own, reads, &mut duties.scan)?;
        let mut events = Vec::new();
        for s in &found {
            if !duties.state.reported.contains(&s.claim) {
                duties.state.reported.push(s.claim);
                events.push(DutyEvent::FraudDetected(s.to_json()));
            }
        }
        if !events.is_empty() {
            if duties.state.reported.len() > 1024 {
                duties.state.reported.drain(..512);
            }
            duties.save()?;
        }
        Ok((found, events))
    }

    /// A dispute's status, as the module's calls give it.
    pub fn dispute_json(&self, duties: &Duties, id: &DisputeId) -> Result<Value> {
        let e = duties.state.disputes.iter().find(|d| d.id() == *id).ok_or("not a dispute of this module's")?;
        let p = self.fraud_head(&e.program).map(|(_, p)| p).ok();
        let last = e.last.as_ref();
        let turn = last.map(|d| match (d.turn, e.role) {
            (Party::Claimant, Role::Claimant) | (Party::Challenger, Role::Challenger) => "ours",
            _ => "theirs",
        });
        let rounds_left = last.zip(p).map(|(d, p)| {
            let mut n = d.hi - d.lo;
            let mut r = 0u32;
            while n > 1 {
                n = n.div_ceil(u64::from(p.split.max(2)));
                r += 1;
            }
            r
        });
        Ok(json!({
            "program": hex::encode(e.program),
            "claim": hex::encode(e.claim),
            "challenger": hex::encode(e.challenger),
            "role": e.role,
            "outcome": e.outcome,
            "rounds": e.rounds,
            "roundsLeft": rounds_left,
            "height": e.block.map(|b| b.0),
            "blockHash": e.block.map(|b| hex::encode(b.1)),
            "reason": e.reason,
            "lo": last.map(|d| d.lo),
            "hi": last.map(|d| d.hi),
            "turn": turn,
            "deadline": last.map(|d| d.deadline),
            "bond": last.map(|d| d.bond.to_string()).or_else(|| p.map(|p| p.challenger_bond.to_string())),
            "note": e.note,
            "move": e.due.map(|d| d.kind),
        }))
    }

    /// [`MoneroAttestation::dispute_json`] of the dispute on `claim` the
    /// configured account is party to (as challenger, or the one challenge
    /// of its claim if it has a single one).
    pub fn dispute_status(&self, duties: &Duties, program: &AccountId, claim: &ClaimId) -> Result<Value> {
        let mine: Vec<&DisputeEntry> =
            duties.state.disputes.iter().filter(|d| &d.program == program && &d.claim == claim).collect();
        let e = mine
            .iter()
            .find(|d| d.role == Role::Challenger)
            .or(mine.first())
            .ok_or("no dispute of this module's on that claim")?;
        self.dispute_json(duties, &e.id())
    }

    /// One pass of the duties on the configured attestation, as
    /// [`MoneroAttestation::tick_with`] does with no push running.
    pub fn tick(&self, duties: &mut Duties) -> (Vec<DutyEvent>, Vec<String>) {
        self.tick_with(duties, false)
    }

    /// One pass of the duties on the configured attestation: relay and
    /// finalize (if `auto_relay`), defend the account's claims and play the
    /// disputes it started (if `auto_defend`; else only read them,
    /// [`MoneroAttestation::refresh`]: no dispute's move is sent), and watch
    /// (if `auto_watch`). Errors of one duty do not stop the others; they
    /// come back as text.
    ///
    /// `pushing`: a push job sends headers as the account. The pass then
    /// does not relay or finalize (the push is the one sender of headers;
    /// `auto_relay` takes over from the tip once it has ended), and reads
    /// [`PassReads::PUSHING`] records at most, not [`PassReads::IDLE`]: the
    /// reads wait in `lez_core` between the push's transactions. A dispute's
    /// move is still sent when it is due (`auto_defend`), a stake being at
    /// risk; it takes its turn at the one send lane.
    pub fn tick_with(&self, duties: &mut Duties, pushing: bool) -> (Vec<DutyEvent>, Vec<String>) {
        let out = self.tick_as(duties, if pushing { PassMode::Push } else { PassMode::Alone });
        (out.events, out.errors)
    }

    /// [`MoneroAttestation::tick_with`], for a pass in `mode`, saying what it
    /// found of relaying ([`Relayed`]).
    ///
    /// With `auto_relay` and nobody else sending ([`PassMode::Alone`],
    /// [`PassMode::Catching`]) the pass finalizes, then reads where the claims
    /// go on and claims a batch of the node's next headers: `Catching` claims
    /// nothing when more than a batch is missing, and says so
    /// ([`Relayed::CatchUp`]) for the caller to start a push job, which
    /// claims at the pace of a push, not of a pass. Why it cannot relay (not
    /// staked, the attestation not readable, …) is [`Relayed::Waiting`], not
    /// an error of the pass.
    pub fn tick_as(&self, duties: &mut Duties, mode: PassMode) -> TickOut {
        let mut out = TickOut { events: Vec::new(), errors: Vec::new(), relayed: Relayed::Idle };
        let auto = self.config.auto_relay;
        let program = match self.config.attestation() {
            Ok(p) => p,
            Err(e) => {
                if auto {
                    out.relayed = Relayed::Waiting(Wait::new(WaitWhy::NoAttestation, e.clone()));
                }
                out.errors.push(e);
                return out;
            }
        };
        let (params, tip) = match self.head(&program) {
            Ok(h) => (
                match h.config.pow {
                    PowMode::FraudProof(p) => Some(p),
                    PowMode::Unchecked => None,
                },
                h.chain.tip.height,
            ),
            Err(e) => {
                if auto && matches!(mode, PassMode::Alone | PassMode::Catching | PassMode::Held) {
                    out.relayed = Relayed::Waiting(read_wait(e.clone()));
                }
                out.errors.push(e);
                return out;
            }
        };
        // Who sends headers: the pass itself, or a push job (by hand, or the
        // catch-up's own).
        let alone = matches!(mode, PassMode::Alone | PassMode::Catching | PassMode::Held);
        let finalizing = auto && alone;
        let claiming = auto && matches!(mode, PassMode::Alone | PassMode::Catching);
        let Some(params) = params else {
            if claiming {
                out.relayed = self.relay_unchecked(tip, mode, &mut out.errors);
            }
            return out;
        };
        let mut reads = if alone { PassReads::IDLE } else { PassReads::PUSHING };
        if !self.config.account.is_empty() {
            if alone && !duties.recalled {
                // With no relaying to come: a claim that only LEZ knows has to be defended and finalized too.
                let found = self.fraud_head(&program).and_then(|(head, _)| self.claim_parent(duties, &program, &head));
                out.collect(found.map(|_| Vec::new()), "claims");
            }
            if self.config.auto_defend {
                out.collect(self.defend_pass(duties, true, params.challenge_window, reads.claims), "defend");
                out.collect(self.play(duties), "play");
            } else {
                out.collect(self.refresh_pass(duties, params.challenge_window, reads.claims), "disputes");
            }
        }
        if finalizing {
            out.collect(self.finalize_claims(duties).map(|_| Vec::new()), "finalize");
        }
        if claiming {
            out.relayed = match self.relay_plan(duties) {
                Err(Stop::Wait(w)) => {
                    out.errors.push(format!("claim: {}", w.reason));
                    Relayed::Waiting(w)
                }
                Err(Stop::Error(e)) => {
                    out.errors.push(format!("claim: {e}"));
                    Relayed::Failed(e)
                }
                Ok(plan) if plan.behind() > plan.batch() && mode == PassMode::Catching => {
                    // A push job claims the rest: the pass, which goes on to
                    // read, leaves the lez_core's lane to it.
                    reads = PassReads::PUSHING;
                    Relayed::CatchUp { behind: plan.behind(), to_height: plan.count - 1 }
                }
                Ok(plan) if plan.behind() == 0 => Relayed::Level,
                Ok(plan) => match self.relay_claims_with(duties, &plan, u64::MAX) {
                    Ok((from, to)) if from == to => Relayed::Level,
                    Ok((from, to)) => Relayed::Batch { from, to, behind: plan.behind() },
                    Err(e) => {
                        out.errors.push(format!("claim: {e}"));
                        Relayed::Failed(e)
                    }
                },
            };
        }
        if self.config.auto_watch {
            out.collect(self.watch_part(duties, reads.watch).map(|(_, e)| e), "watch");
        }
        out
    }

    /// What a pass relays on an `Unchecked` attestation (no stake, no claims):
    /// a batch of `DEFAULT_BATCH` submissions, or, with `mode` asking for it
    /// and more than a batch missing, the catch-up.
    fn relay_unchecked(&self, tip: u64, mode: PassMode, errors: &mut Vec<String>) -> Relayed {
        let behind = self.node.count().map(|count| count.saturating_sub(tip + 1));
        match behind {
            Err(e) => {
                errors.push(format!("relay: {e}"));
                match read_stop(e.clone()) {
                    Stop::Wait(w) => Relayed::Waiting(w),
                    Stop::Error(_) => Relayed::Failed(e),
                }
            }
            Ok(0) => Relayed::Level,
            Ok(behind) if mode == PassMode::Catching && behind > DEFAULT_BATCH => {
                let to_height = self.node.count().map_or(u64::MAX, |c| c.saturating_sub(1));
                Relayed::CatchUp { behind, to_height }
            }
            Ok(behind) => match self.relay(DEFAULT_BATCH) {
                Ok((from, to)) if from == to => Relayed::Level,
                Ok((from, to)) => Relayed::Batch { from, to, behind },
                Err(e) => {
                    errors.push(format!("relay: {e}"));
                    Relayed::Failed(e)
                }
            },
        }
    }
}
