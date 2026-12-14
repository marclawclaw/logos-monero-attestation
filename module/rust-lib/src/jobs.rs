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
//! [`ReadGate`] is the other half: `lez_core` serializes its calls (its
//! wallet is behind one mutex, held while a transaction is simulated, sent
//! and waited for), so a read that comes in during a push waits for the
//! transaction in flight. The gate lets the push step aside for the reads
//! that are waiting, so that they wait for one transaction, not for a
//! queue of them.

use std::{
    collections::BTreeSet,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Condvar, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Value};

use crate::{
    duties::{Duties, DutyState, PushObserver},
    Lez, MoneroAttestation, Node, Result,
};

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
    /// Wall clock, ms.
    started_at: u64,
    finished_at: Option<u64>,
    started: Option<Instant>,
    ended: Option<Instant>,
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

/// The module's one push job at a time.
#[derive(Default)]
pub struct PushJobs {
    state: Mutex<PushState>,
    /// Signalled when a job is planned or ends.
    changed: Condvar,
    next: AtomicU64,
    cancel: AtomicBool,
}

fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl PushJobs {
    /// Start a job: its id, or, if one runs, `Err` with the status of the
    /// running one.
    pub fn start(&self) -> std::result::Result<u64, Value> {
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !s.phase.active() {
                let job = self.next.fetch_add(1, Ordering::SeqCst) + 1;
                self.cancel.store(false, Ordering::SeqCst);
                *s = PushState {
                    job,
                    phase: PushPhase::Planning,
                    started_at: wall_ms(),
                    started: Some(Instant::now()),
                    ..PushState::default()
                };
                return Ok(job);
            }
        }
        Err(self.status())
    }

    /// Whether a push runs now.
    pub fn running(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).phase.active()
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
            s.total = Some(total);
            s.from = from;
            s.upto = from;
            self.changed.notify_all();
        }
    }

    /// A header transaction was sent: heights below `upto` are pushed.
    pub fn sent(&self, job: u64, upto: u64) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.job == job && s.phase.active() {
            s.upto = s.upto.max(upto);
            s.transactions += 1;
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
    /// failed, lastError, startedAt, finishedAt, elapsedMs, rate, etaMs,
    /// heightsDone }`. `total`, `sent` and `remaining` count headers; `rate`
    /// is headers a second since the start (null before the first); `etaMs`
    /// the time left at that rate (null while running with no rate, or when
    /// not running); `heightsDone`: `{ from, to }`, the heights pushed so
    /// far, `[from, to)`. The last job's, once it ended, until the next.
    pub fn status(&self) -> Value {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let sent = s.upto.saturating_sub(s.from);
        let running = s.phase.active();
        let elapsed = s.started.map(|t| s.ended.unwrap_or_else(Instant::now).saturating_duration_since(t));
        let rate = elapsed
            .filter(|e| !e.is_zero() && sent > 0)
            .map(|e| (sent as f64 / e.as_secs_f64() * 1000.0).round() / 1000.0);
        let remaining = s.total.map(|t| t.saturating_sub(sent));
        let eta = match (running, rate, remaining) {
            (true, Some(r), Some(left)) if r > 0.0 => Some((left as f64 / r * 1000.0).round() as u64),
            _ => None,
        };
        json!({
            "job": s.job,
            "state": s.phase.name(),
            "running": running,
            "cancelling": running && s.cancelling,
            "total": s.total,
            "sent": sent,
            "remaining": remaining,
            "transactions": s.transactions,
            "failed": s.failed,
            "lastError": s.last_error,
            "startedAt": if s.job == 0 { Value::Null } else { json!(s.started_at) },
            "finishedAt": s.finished_at,
            "elapsedMs": elapsed.map(|e| u64::try_from(e.as_millis()).unwrap_or(u64::MAX)),
            "rate": rate,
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
}

impl PushObserver for Observer<'_> {
    fn planned(&mut self, from: u64, total: u64) {
        self.jobs.planned(self.job, from, total);
    }

    fn sent(&mut self, upto: u64) {
        self.jobs.sent(self.job, upto);
    }

    fn stop(&mut self) -> bool {
        self.jobs.cancelled(self.job)
    }

    fn synced(&mut self, local: &Duties) {
        let added_own: Vec<_> = local.state.own.iter().filter(|c| !self.own.contains(&c.id)).cloned().collect();
        let added_caches: Vec<_> =
            local.state.caches.iter().filter(|(_, _, id)| !self.caches.contains(id)).cloned().collect();
        self.own.extend(local.state.own.iter().map(|c| c.id));
        self.caches.extend(local.state.caches.iter().map(|c| c.2));
        if added_own.is_empty() && added_caches.is_empty() {
            return;
        }
        // The lock is held to add a few entries and save, not while the job
        // sends or reads.
        let Ok(mut d) = self.shared.lock() else { return };
        for c in added_own {
            if !d.state.own.iter().any(|o| o.id == c.id) {
                d.state.own.push(c);
            }
        }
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

/// Run push job `job` to its end, on the calling thread: push the headers
/// the attestation lacks up to `to_height` ([`MoneroAttestation::push_headers`]),
/// reporting to `jobs`. The duties are worked on as a copy, merged back
/// between transactions, so that no lock is held while a transaction is sent.
/// Never panics: a panic is the job's error.
pub fn run_push<N: Node, L: Lez>(
    jobs: &PushJobs,
    job: u64,
    chain: &MoneroAttestation<N, L>,
    shared: &Mutex<Duties>,
    seen: &Mutex<DutyState>,
    to_height: u64,
) {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut local = match shared.lock() {
            Ok(d) => Duties::view(d.state.clone()),
            Err(e) => return Err(e.to_string()),
        };
        let mut obs = Observer {
            jobs,
            job,
            shared,
            seen,
            own: local.state.own.iter().map(|c| c.id).collect(),
            caches: local.state.caches.iter().map(|c| c.2).collect(),
        };
        chain.push_headers_with(&mut local, to_height, &mut obs)
    }))
    .unwrap_or_else(|_| Err("the push panicked".into()));
    jobs.finish(job, result);
}
