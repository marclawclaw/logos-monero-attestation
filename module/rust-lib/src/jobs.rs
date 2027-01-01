//! Background jobs: what keeps a call that takes minutes from holding up the
//! module.
//!
//! A call that sends many LEZ transactions (`push_headers`: one per header,
//! about one a second) does not run in the call. The call starts a job on a
//! thread of its own and answers at once; the job's progress is a read,
//! `push_status`, that touches nothing but the status kept here. One push
//! runs at a time, and `push_cancel` stops it after the transaction in
//! flight.
//!
//! Nothing here is held across a call to the node or to LEZ: the status is
//! behind a mutex taken only to read or write a few numbers, and a job that
//! needs the duties' memory ([`Duties`]) works on a copy of it and merges
//! what it added back, under the lock, between two transactions
//! ([`run_push`]).
//!
//! A push does not hang when LEZ stops answering. Every call out is bounded
//! ([`crate::guard`]), so a send that gets no answer is an error; the job
//! then tries again after a pause, up to [`PushPolicy::attempts`] times in a
//! row without progress, saying so in the status (`retry`), and ends as
//! `failed` with `lastError` when they are spent. The status is memory only:
//! it answers whatever LEZ does.
//!
//! [`ReadGate`] is the other half: `lez_core` serializes its calls (its
//! wallet is behind one mutex, held while a transaction is simulated, sent
//! and waited for), so a read that comes in during a push waits for the
//! transaction in flight. The gate lets the push step aside for the reads
//! that are waiting, so that they wait for one transaction, not for a
//! queue of them.

use std::{
    collections::{BTreeSet, VecDeque},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Condvar, Mutex, MutexGuard, TryLockError,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Value};

use crate::{
    duties::{Duties, DutyState, PushObserver},
    guard::is_unreachable,
    Lez, MoneroAttestation, Node, Result,
};

/// `m`, if it is free within `wait`: never waits for good on a lock another
/// thread may hold across a slow pass. A poisoned lock guards nothing that
/// can be trusted less than it was.
pub fn lock_for<T>(m: &Mutex<T>, wait: Duration) -> Result<MutexGuard<'_, T>> {
    let deadline = Instant::now() + wait;
    loop {
        match m.try_lock() {
            Ok(g) => return Ok(g),
            Err(TryLockError::Poisoned(e)) => return Ok(e.into_inner()),
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(format!("busy: the duties are in use (waited {} s)", wait.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// How a push job meets a call that gets no answer.
#[derive(Clone, Debug)]
pub struct PushPolicy {
    /// Tries in a row that end without a header sent, the first included:
    /// then the push fails.
    pub attempts: u32,
    /// The pause before the second try; each next is twice the one before.
    pub backoff: Duration,
    /// How long the job waits for the duties' lock between two transactions
    /// (a pass of the duties holds it).
    pub lock_wait: Duration,
}

impl Default for PushPolicy {
    fn default() -> Self {
        PushPolicy { attempts: 3, backoff: Duration::from_secs(10), lock_wait: Duration::from_secs(60) }
    }
}

/// The span the push's recent pace is read over: the time left follows what
/// the push does now, not what it did on average since it began (a push that
/// slows would show a time left that only grows).
pub const RECENT_WINDOW: Duration = Duration::from_secs(60);

/// Transactions sent before the recent pace is given: fewer say nothing.
pub const RECENT_MIN_SENDS: u64 = 3;

/// The least span a recent pace is read over: a shorter one is noise.
pub const RECENT_MIN_SPAN: Duration = Duration::from_secs(10);

/// How a push stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PushPhase {
    /// No push has run since the module started.
    #[default]
    Idle,
    /// Reading what is missing, before the first transaction.
    Planning,
    Running,
    /// Done: every header sent (or none was missing).
    Done,
    /// Stopped by an error: `lastError`.
    Failed,
    /// Stopped by `push_cancel`.
    Cancelled,
}

impl PushPhase {
    fn name(self) -> &'static str {
        match self {
            PushPhase::Idle => "idle",
            PushPhase::Planning => "planning",
            PushPhase::Running => "running",
            PushPhase::Done => "done",
            PushPhase::Failed => "failed",
            PushPhase::Cancelled => "cancelled",
        }
    }

    fn active(self) -> bool {
        matches!(self, PushPhase::Planning | PushPhase::Running)
    }
}

#[derive(Debug, Default)]
struct PushState {
    job: u64,
    phase: PushPhase,
    /// Started by `autoRelay` (a catch-up), not by `push_headers`.
    auto: bool,
    /// `push_cancel` was called: the job stops after its transaction.
    cancelling: bool,
    /// Headers to push, once the plan is known.
    total: Option<u64>,
    /// The first height the job pushes, and the one after its last so far.
    from: u64,
    upto: u64,
    /// Header transactions sent.
    transactions: u64,
    /// Transactions that failed (the job stops at the first).
    failed: u64,
    last_error: Option<String>,
    /// Waiting to try again after an error that a retry may cure.
    retry: Option<Retry>,
    /// Tries made again, over the job.
    retries: u64,
    /// Wall clock, ms.
    started_at: u64,
    finished_at: Option<u64>,
    started: Option<Instant>,
    ended: Option<Instant>,
    /// When each header transaction was sent, and the height after it: the
    /// recent pace ([`RECENT_WINDOW`]). The first is the plan's (no header
    /// sent yet). Only the span of the window is kept, and the sample before
    /// it, which the window starts from.
    samples: VecDeque<(Instant, u64)>,
}

impl PushState {
    /// Headers a second over the last [`RECENT_WINDOW`] up to `now`, once
    /// [`RECENT_MIN_SENDS`] transactions are sent and the span is at least
    /// [`RECENT_MIN_SPAN`]; else none. A push that has stopped sending has a
    /// pace that falls, as it should.
    fn recent_rate(&self, now: Instant) -> Option<f64> {
        if self.transactions < RECENT_MIN_SENDS {
            return None;
        }
        let cutoff = now.checked_sub(RECENT_WINDOW);
        // The newest sample as old as the window; else the oldest held.
        let (from, was) = self
            .samples
            .iter()
            .rev()
            .find(|(t, _)| cutoff.is_some_and(|c| *t <= c))
            .or_else(|| self.samples.front())
            .copied()?;
        let span = now.saturating_duration_since(from);
        if span < RECENT_MIN_SPAN {
            return None;
        }
        Some(self.upto.saturating_sub(was) as f64 / span.as_secs_f64())
    }
}

/// A try that failed, and the next one.
#[derive(Debug)]
struct Retry {
    /// The try that failed, from 1, and how many there are at most.
    attempt: u32,
    of: u32,
    error: String,
    at: Instant,
}

/// What `push_headers` waits for before it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Planned {
    /// The plan is known: this many headers to push.
    Total(u64),
    /// The job ended before it had a plan (an error: the reason).
    Failed(String),
    /// Still reading: the status says when it is done.
    Pending,
}

/// Which push runs, if one does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushKind {
    /// None runs.
    None,
    /// One started by `push_headers`.
    Manual,
    /// `autoRelay`'s catch-up.
    Auto,
}

/// The module's one push job at a time.
#[derive(Default)]
pub struct PushJobs {
    state: Mutex<PushState>,
    /// Signalled when a job is planned or ends.
    changed: Condvar,
    next: AtomicU64,
    cancel: AtomicBool,
    /// Until when header sends step aside ([`PushJobs::step_aside`]).
    aside: Mutex<Option<Instant>>,
}

/// The longest one [`PushJobs::step_aside`] holds: a caller that is gone
/// cannot stop the relaying, and one that still waits asks again.
pub const MAX_ASIDE: Duration = Duration::from_secs(30);

/// The wall clock, in ms.
pub fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl PushJobs {
    /// Start a job: its id, or, if one runs, `Err` with the status of the
    /// running one.
    pub fn start(&self) -> std::result::Result<u64, Value> {
        self.start_as(false)
    }

    /// [`PushJobs::start`] for `autoRelay`'s catch-up: the status says the
    /// push is automatic (`auto`).
    pub fn start_auto(&self) -> std::result::Result<u64, Value> {
        self.start_as(true)
    }

    fn start_as(&self, auto: bool) -> std::result::Result<u64, Value> {
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !s.phase.active() {
                let job = self.next.fetch_add(1, Ordering::SeqCst) + 1;
                self.cancel.store(false, Ordering::SeqCst);
                *s = PushState {
                    job,
                    phase: PushPhase::Planning,
                    auto,
                    started_at: wall_ms(),
                    started: Some(Instant::now()),
                    ..PushState::default()
                };
                return Ok(job);
            }
        }
        Err(self.status())
    }

    /// A person waits for LEZ's wallet: no header transaction is started for
    /// `time` (at most [`MAX_ASIDE`]; zero ends it now). `lez_core` serves one
    /// call at a time and simulates each transaction before it sends it, so a
    /// push leaves it too little time for what the person opened. The
    /// transaction in flight ends as usual. Each call replaces the last.
    pub fn step_aside(&self, time: Duration) {
        let until = (!time.is_zero()).then(|| Instant::now() + time.min(MAX_ASIDE));
        *self.aside.lock().unwrap_or_else(|e| e.into_inner()) = until;
    }

    /// How long header sends still step aside, if they do.
    pub fn aside(&self) -> Option<Duration> {
        let until = (*self.aside.lock().unwrap_or_else(|e| e.into_inner()))?;
        let left = until.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    }

    /// Whether a push runs now.
    pub fn running(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).phase.active()
    }

    /// Which push runs now, if one does.
    pub fn kind(&self) -> PushKind {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match (s.phase.active(), s.auto) {
            (false, _) => PushKind::None,
            (true, false) => PushKind::Manual,
            (true, true) => PushKind::Auto,
        }
    }

    /// How `job` ended, once it has: its phase's name (`done`, `failed`,
    /// `cancelled`), and the transactions it sent. None while it runs, or if
    /// a later job has replaced it.
    pub fn ended(&self, job: u64) -> Option<(&'static str, u64)> {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (s.job == job && !s.phase.active()).then(|| (s.phase.name(), s.transactions))
    }

    /// Headers the running push has left to send (none if none runs, or its
    /// plan is not read).
    pub fn remaining(&self) -> Option<u64> {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !s.phase.active() {
            return None;
        }
        s.total.map(|t| t.saturating_sub(s.upto.saturating_sub(s.from)))
    }

    /// Ask the running job to stop after the transaction in flight. Whether
    /// one was running.
    pub fn cancel(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.phase.active() {
            s.cancelling = true;
            self.cancel.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    /// Whether `job` was asked to stop.
    pub fn cancelled(&self, job: u64) -> bool {
        self.cancel.load(Ordering::SeqCst) && self.state.lock().unwrap_or_else(|e| e.into_inner()).job == job
    }

    /// The plan: `total` headers from height `from`.
    pub fn planned(&self, job: u64, from: u64, total: u64) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.job == job && s.phase.active() {
            s.phase = PushPhase::Running;
            s.retry = None;
            if s.total.is_some() {
                // Planned again, after a try that failed: what was pushed
                // stays pushed (and what a lost reply hid is on LEZ: the
                // plan starts after it), and what is missing now is the rest.
                s.upto = s.upto.max(from);
                s.total = Some(s.upto.saturating_sub(s.from) + total);
            } else {
                s.total = Some(total);
                s.from = from;
                s.upto = from;
                s.samples.push_back((Instant::now(), from));
            }
            self.changed.notify_all();
        }
    }

    /// A try failed with `error`, which a retry may cure: the next, number
    /// `attempt + 1` of `of`, comes after `pause`.
    pub fn retrying(&self, job: u64, attempt: u32, of: u32, error: &str, pause: Duration) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.job == job && s.phase.active() {
            s.retries += 1;
            s.last_error = Some(error.to_owned());
            s.retry = Some(Retry { attempt, of, error: error.to_owned(), at: Instant::now() + pause });
        }
    }

    /// Header transactions sent so far by `job`.
    pub fn progress(&self, job: u64) -> u64 {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.job == job {
            s.transactions
        } else {
            0
        }
    }

    /// A header transaction was sent: heights below `upto` are pushed.
    pub fn sent(&self, job: u64, upto: u64) {
        self.sent_at(job, upto, Instant::now());
    }

    /// [`PushJobs::sent`] as of `at`.
    pub fn sent_at(&self, job: u64, upto: u64, at: Instant) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.job == job && s.phase.active() {
            s.upto = s.upto.max(upto);
            s.transactions += 1;
            s.retry = None;
            let height = s.upto;
            s.samples.push_back((at, height));
            // Keep the newest sample the window starts from, and what follows.
            let cutoff = at.checked_sub(RECENT_WINDOW);
            while s.samples.len() > 2 && cutoff.is_some_and(|c| s.samples[1].0 <= c) {
                s.samples.pop_front();
            }
        }
    }

    /// The job ended: with the heights pushed, `[from, to)`, or the error.
    pub fn finish(&self, job: u64, result: Result<(u64, u64)>) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.job != job || !s.phase.active() {
            return;
        }
        match result {
            Ok((from, to)) => {
                // A job that ended well has no error to show.
                s.last_error = None;
                if s.total.is_none() {
                    s.from = from;
                    s.upto = to;
                    s.total = Some(to.saturating_sub(from));
                }
                s.phase = if s.cancelling && s.total.is_some_and(|t| s.upto.saturating_sub(s.from) < t) {
                    PushPhase::Cancelled
                } else {
                    PushPhase::Done
                };
            }
            Err(e) => {
                s.failed += 1;
                s.last_error = Some(e);
                s.phase = PushPhase::Failed;
            }
        }
        s.cancelling = false;
        s.retry = None;
        s.finished_at = Some(wall_ms());
        s.ended = Some(Instant::now());
        self.changed.notify_all();
    }

    /// Wait up to `wait` for `job` to have a plan or to end.
    pub fn wait_planned(&self, job: u64, wait: Duration) -> Planned {
        let deadline = Instant::now() + wait;
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if s.job != job {
                return Planned::Pending;
            }
            if let Some(total) = s.total {
                return Planned::Total(total);
            }
            if !s.phase.active() {
                return match &s.last_error {
                    Some(e) => Planned::Failed(e.clone()),
                    None => Planned::Pending,
                };
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Planned::Pending;
            }
            s = self.changed.wait_timeout(s, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// The push's status: `{ job, state (idle|planning|running|done|failed|
    /// cancelled), running, cancelling, total, sent, remaining, transactions,
    /// failed, lastError, retry, retries, startedAt, finishedAt, elapsedMs,
    /// rate, recentRate, etaMs, heightsDone }`. `retry`: while the job waits
    /// to try again after a call that got no answer, `{ attempt, of, error,
    /// nextInMs }` (the try that failed, the tries there are, why, the pause
    /// left), else null; `retries`, the tries made again so far. `total`,
    /// `sent` and `remaining` count headers; `rate` is headers a second since
    /// the start (null before the first); `recentRate` headers a second over
    /// the last [`RECENT_WINDOW`] (60 s), null until [`RECENT_MIN_SENDS`]
    /// transactions are sent and [`RECENT_MIN_SPAN`] has passed; `etaMs` the
    /// time left at the recent rate, not the average since the start (a push
    /// that slows shows the time left it has now, not one that creeps up
    /// from an old average): null while there is no recent rate or it is 0,
    /// and when not running; `heightsDone`: `{ from, to }`, the heights
    /// pushed so far, `[from, to)`; `auto`: the push was started by
    /// `autoRelay` (a catch-up), not by `push_headers`; `asideMs`: how long
    /// header sends still wait for a person who needs LEZ's wallet
    /// ([`PushJobs::step_aside`]), else null. The last job's, once it ended,
    /// until the next.
    pub fn status(&self) -> Value {
        self.status_at(Instant::now())
    }

    /// [`PushJobs::status`] as of `now`.
    pub fn status_at(&self, now: Instant) -> Value {
        let aside = self.aside().map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let sent = s.upto.saturating_sub(s.from);
        let running = s.phase.active();
        let at = s.ended.unwrap_or(now);
        let elapsed = s.started.map(|t| at.saturating_duration_since(t));
        let round = |r: f64| (r * 1000.0).round() / 1000.0;
        let rate = elapsed.filter(|e| !e.is_zero() && sent > 0).map(|e| round(sent as f64 / e.as_secs_f64()));
        let recent = s.recent_rate(at).map(round);
        let remaining = s.total.map(|t| t.saturating_sub(sent));
        let eta = match (running, recent, remaining) {
            (true, Some(r), Some(left)) if r > 0.0 => Some((left as f64 / r * 1000.0).round() as u64),
            _ => None,
        };
        json!({
            "job": s.job,
            "state": s.phase.name(),
            "auto": s.auto,
            "running": running,
            "cancelling": running && s.cancelling,
            "total": s.total,
            "sent": sent,
            "remaining": remaining,
            "transactions": s.transactions,
            "failed": s.failed,
            "lastError": s.last_error,
            "retry": s.retry.as_ref().map(|r| json!({
                "attempt": r.attempt,
                "of": r.of,
                "error": r.error,
                "nextInMs": u64::try_from(r.at.saturating_duration_since(Instant::now()).as_millis()).unwrap_or(u64::MAX),
            })),
            "retries": s.retries,
            "asideMs": aside,
            "startedAt": if s.job == 0 { Value::Null } else { json!(s.started_at) },
            "finishedAt": s.finished_at,
            "elapsedMs": elapsed.map(|e| u64::try_from(e.as_millis()).unwrap_or(u64::MAX)),
            "rate": rate,
            "recentRate": recent,
            "etaMs": eta,
            "heightsDone": if s.total.is_some() { json!({ "from": s.from, "to": s.upto }) } else { Value::Null },
        })
    }
}

/// Reads in flight, for the sends that step aside for them.
#[derive(Default)]
pub struct ReadGate {
    reading: AtomicUsize,
    /// Signalled when the last read ends: the mutex guards nothing.
    idle: Condvar,
    lock: Mutex<()>,
}

/// A read in flight: the gate's count, while it lives.
pub struct Reading<'a>(&'a ReadGate);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        if self.0.reading.fetch_sub(1, Ordering::SeqCst) == 1 {
            let _g = self.0.lock.lock().unwrap_or_else(|e| e.into_inner());
            self.0.idle.notify_all();
        }
    }
}

impl ReadGate {
    pub const fn new() -> Self {
        ReadGate { reading: AtomicUsize::new(0), idle: Condvar::new(), lock: Mutex::new(()) }
    }

    /// A read begins; it ends when the guard is dropped.
    pub fn enter(&self) -> Reading<'_> {
        self.reading.fetch_add(1, Ordering::SeqCst);
        Reading(self)
    }

    /// How many reads are in flight.
    pub fn reads(&self) -> usize {
        self.reading.load(Ordering::SeqCst)
    }

    /// Wait until no read is in flight, at most `max`: a flood of reads
    /// cannot hold a push back for good. Whether it was idle.
    pub fn wait_idle(&self, max: Duration) -> bool {
        let deadline = Instant::now() + max;
        let mut g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        while self.reading.load(Ordering::SeqCst) > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            g = self.idle.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }
}

/// What makes a push job `autoRelay`'s catch-up: it stops when `autoRelay` is
/// switched off, and it finalizes between its transactions.
pub struct CatchUpPolicy<'a> {
    /// Whether `autoRelay` is still on: asked before each transaction.
    pub wanted: &'a dyn Fn() -> bool,
    /// At most how often the job finalizes the claims whose windows ran.
    pub finalize_every: Duration,
}

/// Merges what a push job added to its copy of the duties into the shared
/// duties, and reports its progress.
struct Observer<'a> {
    jobs: &'a PushJobs,
    job: u64,
    shared: &'a Mutex<Duties>,
    seen: &'a Mutex<DutyState>,
    /// What the copy held at the last merge.
    own: BTreeSet<monero_attestation_types::ClaimId>,
    caches: BTreeSet<monero_attestation_types::ClaimId>,
    /// How finalizing went at the last merge.
    finalize: crate::duties::FinalizeNote,
    /// How long a merge waits for the shared duties.
    lock_wait: Duration,
    /// `autoRelay`'s catch-up: when to stop and finalize.
    catch_up: Option<&'a CatchUpPolicy<'a>>,
    last_finalize: Instant,
}

impl Observer<'_> {
    /// Merge what `local` added since the last merge, and forget what it
    /// finalized. If the shared duties are not free within `wait` nothing is
    /// merged (it is, at the next).
    fn merge(&mut self, local: &Duties, wait: Duration) {
        let now_own: BTreeSet<_> = local.state.own.iter().map(|c| c.id).collect();
        let added_own: Vec<_> = local.state.own.iter().filter(|c| !self.own.contains(&c.id)).cloned().collect();
        let removed: BTreeSet<_> = self.own.difference(&now_own).copied().collect();
        let added_caches: Vec<_> =
            local.state.caches.iter().filter(|(_, _, id)| !self.caches.contains(id)).cloned().collect();
        if added_own.is_empty()
            && added_caches.is_empty()
            && removed.is_empty()
            && local.state.finalize == self.finalize
        {
            return;
        }
        // The lock is held to add a few entries and save, not while the job
        // sends or reads; and it is waited for for a time, not for good: a
        // pass of the duties holds it while it reads.
        let mut d = match lock_for(self.shared, wait) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("monero_attestation_module: push: not merged into the duties yet: {e}");
                return;
            }
        };
        self.own.extend(added_own.iter().map(|c| c.id));
        self.own.retain(|id| !removed.contains(id));
        self.caches.extend(added_caches.iter().map(|c| c.2));
        for c in added_own {
            if !removed.contains(&c.id) && !d.state.own.iter().any(|o| o.id == c.id) {
                d.state.own.push(c);
            }
        }
        d.forget(&removed);
        // How finalizing goes (the batch it has settled on, and why it
        // fails if it does): the copy finalized between its transactions.
        self.finalize = local.state.finalize.clone();
        d.state.finalize = self.finalize.clone();
        for c in added_caches {
            if !d.state.caches.iter().any(|k| k.2 == c.2) {
                d.state.caches.push(c);
            }
        }
        if let Err(e) = d.save() {
            eprintln!("monero_attestation_module: push: cannot save the duties: {e}");
        }
        if let Ok(mut seen) = self.seen.lock() {
            *seen = d.state.clone();
        }
    }
}

impl PushObserver for Observer<'_> {
    fn planned(&mut self, from: u64, total: u64) {
        self.jobs.planned(self.job, from, total);
    }

    fn sent(&mut self, upto: u64) {
        self.jobs.sent(self.job, upto);
    }

    fn stop(&mut self) -> bool {
        if self.jobs.cancelled(self.job) {
            return true;
        }
        // `autoRelay` switched off: the catch-up stops after the transaction
        // in flight, as a cancelled push does.
        if self.catch_up.is_some_and(|c| !(c.wanted)()) {
            self.jobs.cancel();
            return true;
        }
        false
    }

    fn wait_turn(&mut self) {
        while let Some(left) = self.jobs.aside() {
            if self.stop() {
                return;
            }
            std::thread::sleep(left.min(Duration::from_millis(50)));
        }
    }

    fn synced(&mut self, local: &Duties) {
        self.merge(local, self.lock_wait);
    }

    fn finalizing(&mut self) -> bool {
        let Some(c) = self.catch_up else { return false };
        if self.last_finalize.elapsed() < c.finalize_every {
            return false;
        }
        self.last_finalize = Instant::now();
        true
    }
}

/// Run push job `job` to its end, on the calling thread, as [`run_push_with`]
/// does with the default [`PushPolicy`].
pub fn run_push<N: Node, L: Lez>(
    jobs: &PushJobs,
    job: u64,
    chain: &MoneroAttestation<N, L>,
    shared: &Mutex<Duties>,
    seen: &Mutex<DutyState>,
    to_height: u64,
) {
    run_push_with(jobs, job, chain, shared, seen, to_height, &PushPolicy::default());
}

/// Run push job `job` to its end, on the calling thread: push the headers
/// the attestation lacks up to `to_height` ([`MoneroAttestation::push_headers`]),
/// reporting to `jobs`. The duties are worked on as a copy, merged back
/// between transactions, so that no lock is held while a transaction is sent.
///
/// A try that ends in an error that says a module did not answer
/// ([`is_unreachable`]) is made again after a pause, which the status shows
/// (`retry`); it goes on from what is on LEZ. `policy.attempts` tries in a
/// row that send no header end the job as failed. Any other error ends it at
/// once. Never panics: a panic is the job's error.
pub fn run_push_with<N: Node, L: Lez>(
    jobs: &PushJobs,
    job: u64,
    chain: &MoneroAttestation<N, L>,
    shared: &Mutex<Duties>,
    seen: &Mutex<DutyState>,
    to_height: u64,
    policy: &PushPolicy,
) {
    let _ = run_push_as(jobs, job, chain, shared, seen, to_height, policy, None);
}

/// [`run_push_with`], for a job that `catch_up` makes `autoRelay`'s: it stops
/// when `autoRelay` is off and finalizes between its transactions. The job's
/// result, as `jobs` has it.
#[allow(clippy::too_many_arguments)]
pub fn run_push_as<N: Node, L: Lez>(
    jobs: &PushJobs,
    job: u64,
    chain: &MoneroAttestation<N, L>,
    shared: &Mutex<Duties>,
    seen: &Mutex<DutyState>,
    to_height: u64,
    policy: &PushPolicy,
    catch_up: Option<&CatchUpPolicy<'_>>,
) -> Result<(u64, u64)> {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut local = match lock_for(shared, policy.lock_wait) {
            Ok(d) => Duties::view(d.state.clone()),
            Err(e) => return Err(e),
        };
        let mut obs = Observer {
            jobs,
            job,
            shared,
            seen,
            own: local.state.own.iter().map(|c| c.id).collect(),
            caches: local.state.caches.iter().map(|c| c.2).collect(),
            finalize: local.state.finalize.clone(),
            lock_wait: policy.lock_wait,
            catch_up,
            last_finalize: Instant::now(),
        };
        let (mut first, mut last): (Option<u64>, u64) = (None, 0);
        let mut failed_in_a_row = 0u32;
        let mut pause = policy.backoff;
        let outcome = loop {
            let before = jobs.progress(job);
            match chain.push_headers_with(&mut local, to_height, &mut obs) {
                Ok((from, to)) => {
                    first.get_or_insert(from);
                    last = last.max(to);
                    break Ok((first.unwrap_or(from), last));
                }
                Err(e) if is_unreachable(&e) && !obs.stop() => {
                    failed_in_a_row = if jobs.progress(job) > before { 1 } else { failed_in_a_row + 1 };
                    if failed_in_a_row >= policy.attempts {
                        break Err(format!("gave up after {failed_in_a_row} tries in a row: {e}"));
                    }
                    if jobs.progress(job) > before {
                        pause = policy.backoff;
                    }
                    eprintln!(
                        "monero_attestation_module: push: try {failed_in_a_row} of {} failed: {e}; again in {} s",
                        policy.attempts,
                        pause.as_secs_f32()
                    );
                    jobs.retrying(job, failed_in_a_row, policy.attempts, &e, pause);
                    // The pause, in slices: cancelled, it ends at once.
                    let until = Instant::now() + pause;
                    while Instant::now() < until && !obs.stop() {
                        std::thread::sleep(Duration::from_millis(20).min(until - Instant::now()));
                    }
                    pause = pause.saturating_mul(2);
                }
                Err(e) => break Err(e),
            }
        };
        // What the last steps added, merged for good if the duties are free.
        obs.merge(&local, policy.lock_wait.saturating_mul(2));
        outcome
    }))
    .unwrap_or_else(|_| Err("the push panicked".into()));
    jobs.finish(job, result.clone());
    result
}

/// A duties pass that takes longer than this is said to have.
pub const PASS_WATCHDOG: Duration = Duration::from_secs(120);

/// The duties' loop: a `pass` every `every` from the start of the one before,
/// until `stop`, and never with less than a quarter of `every` of rest after
/// one. (Until v0.3.11 the loop slept `every` after each pass ended, so a pass
/// of 35 s made a cycle of 55 s: the pass that claims a batch waits for its
/// transaction's block.) A pass that panics is logged and the loop goes on (a
/// thread that died with it would leave the duties undone, silently); a pass
/// that takes long is logged too.
pub fn run_worker(every: Duration, stop: &AtomicBool, mut pass: impl FnMut()) {
    let rest = every / 4;
    let mut next = Instant::now() + every;
    while !stop.load(Ordering::SeqCst) {
        while Instant::now() < next && !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(50).min(next.saturating_duration_since(Instant::now())));
        }
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let began = Instant::now();
        if catch_unwind(AssertUnwindSafe(&mut pass)).is_err() {
            eprintln!("monero_attestation_module: duties: a pass panicked; the next runs as usual");
        }
        let took = began.elapsed();
        if took > PASS_WATCHDOG {
            eprintln!("monero_attestation_module: watchdog: a duties pass took {} s", took.as_secs());
        }
        next = (began + every).max(Instant::now() + rest);
    }
}
