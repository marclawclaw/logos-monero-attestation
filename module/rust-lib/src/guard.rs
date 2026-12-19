//! Bounded calls to the other modules: no call into `lez_core` or
//! `monero_node_module` waits for ever, whatever the transport does.
//!
//! The SDK's calls have a timeout (the protocol's default, 20 s; a call may
//! ask for its own), but a reply lost on the way, a replica that never
//! arrives or a provider that never answers must not be able to hold a
//! thread of this module for good, and with it a lock or the send lane. So
//! every call out is made by [`Guarded`]: it runs the call on a helper thread
//! and waits for it for a time, at most. If the time is up the caller gets an
//! error ("no answer within …") and goes on; the helper thread is left to
//! end whenever the call ends (the SDK's own timeout ends it, in practice),
//! and counts as outstanding until it does. While too many calls are
//! outstanding the target is taken as not answering and further calls fail
//! at once, without a thread each.
//!
//! The send lane lives here too: the module's transactions go one at a time
//! (a transaction is sent, then waited for, before the next is built on what
//! it wrote, and the wallet takes the signer's nonce when it sends), and the
//! lane is held for one transaction only, for at most the send's timeout, and
//! waited for for a bounded time ([`Policy::lane_wait`]).
//!
//! A call that takes long says so: [`Policy::send_warn_after`] and
//! [`Policy::read_warn_after`] are the watchdogs' first line, repeated every
//! [`Policy::warn_every`] while the call goes on.

use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

use serde_json::Value;

use crate::{Block, Hash, Lez, Node, Result};

/// How long calls may take, and when to say they take long.
#[derive(Clone, Debug)]
pub struct Policy {
    /// A read (a block, an account): how long the caller waits.
    pub read: Duration,
    /// A transaction: sent, waited for in a block, read back.
    pub send: Duration,
    /// How long a send waits for the lane (another transaction in flight).
    pub lane_wait: Duration,
    /// A read that has taken this long is said to (the watchdog's line).
    pub read_warn_after: Duration,
    /// A send that has taken this long is said to.
    pub send_warn_after: Duration,
    /// How often the watchdog repeats its line while a call goes on.
    pub warn_every: Duration,
    /// Calls that may wait on a target that does not answer: past this, calls
    /// to it fail at once.
    pub max_outstanding: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            read: Duration::from_secs(30),
            // lez_core's send (180 s) and its wait for the block (180 s), and
            // the receipt read (20 s): the SDK's timeouts end first, with
            // their own errors, unless a reply is lost.
            send: Duration::from_secs(420),
            lane_wait: Duration::from_secs(120),
            read_warn_after: Duration::from_secs(15),
            send_warn_after: Duration::from_secs(120),
            warn_every: Duration::from_secs(60),
            max_outstanding: 64,
        }
    }
}

/// The transaction lane: one at a time.
#[derive(Default)]
pub struct Lane {
    busy: Mutex<bool>,
    freed: Condvar,
}

/// The lane, held; freed on drop.
pub struct LaneGuard<'a>(&'a Lane);

impl Drop for LaneGuard<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.0.freed.notify_one();
    }
}

impl Lane {
    pub const fn new() -> Self {
        Lane { busy: Mutex::new(false), freed: Condvar::new() }
    }

    /// The lane, once it is free, if that is within `wait`.
    pub fn acquire(&self, wait: Duration) -> Option<LaneGuard<'_>> {
        let deadline = Instant::now() + wait;
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        while *busy {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            busy = self.freed.wait_timeout(busy, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        *busy = true;
        Some(LaneGuard(self))
    }

    /// Whether a transaction is in flight.
    pub fn busy(&self) -> bool {
        *self.busy.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// One target module's calls: its name, its limits, the calls outstanding on
/// it and the lane its transactions share. Shared (an `Arc`) by every
/// [`Guarded`] client of the target, so that its counts are the module's.
pub struct Remote {
    name: &'static str,
    policy: Policy,
    lane: Lane,
    outstanding: Arc<AtomicUsize>,
    /// Where the watchdog's lines go.
    log: fn(&str),
}

fn log_stderr(line: &str) {
    eprintln!("monero_attestation_module: {line}");
}

impl Remote {
    pub fn new(name: &'static str, policy: Policy) -> Self {
        Remote { name, policy, lane: Lane::new(), outstanding: Arc::default(), log: log_stderr }
    }

    /// Send the watchdog's lines to `log` (the module's stderr otherwise).
    pub fn logging_to(mut self, log: fn(&str)) -> Self {
        self.log = log;
        self
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn lane(&self) -> &Lane {
        &self.lane
    }

    /// Calls begun and not yet ended, answered in time or not.
    pub fn outstanding(&self) -> usize {
        self.outstanding.load(Ordering::SeqCst)
    }

    /// `f`, a call to this target, for at most `timeout`: its result, or the
    /// error that says the target did not answer. A panic is the call's error.
    /// `warn_after`: when the watchdog says the call is long.
    pub fn call<T: Send + 'static>(
        &self,
        what: &str,
        timeout: Duration,
        warn_after: Duration,
        f: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.outstanding.fetch_add(1, Ordering::SeqCst) >= self.policy.max_outstanding {
            self.outstanding.fetch_sub(1, Ordering::SeqCst);
            return Err(format!(
                "{}: not answering ({} calls are waiting for it): {what} not tried",
                self.name, self.policy.max_outstanding
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let counter = Arc::clone(&self.outstanding);
        let started = std::thread::Builder::new().name(format!("{}_call", self.name)).spawn(move || {
            let r = catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err("the call panicked".into()));
            counter.fetch_sub(1, Ordering::SeqCst);
            // The caller may have given up: nobody to tell.
            let _ = tx.send(r);
        });
        if let Err(e) = started {
            self.outstanding.fetch_sub(1, Ordering::SeqCst);
            return Err(format!("{}: cannot start the call ({what}): {e}", self.name));
        }
        let begun = Instant::now();
        let mut next_warn = warn_after;
        loop {
            let elapsed = begun.elapsed();
            if elapsed >= timeout {
                (self.log)(&format!(
                    "watchdog: {what} to {} gave up after {} s with no answer; the call may still end by itself",
                    self.name,
                    timeout.as_secs()
                ));
                return Err(format!("{}: no answer within {} s ({what})", self.name, timeout.as_secs()));
            }
            let until = next_warn.min(timeout).saturating_sub(elapsed);
            match rx.recv_timeout(until) {
                Ok(r) => return r,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(format!("{}: the call was lost ({what})", self.name));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let elapsed = begun.elapsed();
                    if elapsed >= next_warn && elapsed < timeout {
                        (self.log)(&format!(
                            "watchdog: {what} to {} has taken {} s so far (gives up after {} s)",
                            self.name,
                            elapsed.as_secs(),
                            timeout.as_secs()
                        ));
                        next_warn = elapsed + self.policy.warn_every;
                    }
                }
            }
        }
    }
}

/// A client of a target module whose every call is bounded ([`Remote::call`]).
pub struct Guarded<T> {
    inner: Arc<T>,
    remote: Arc<Remote>,
}

impl<T> Clone for Guarded<T> {
    fn clone(&self) -> Self {
        Guarded { inner: Arc::clone(&self.inner), remote: Arc::clone(&self.remote) }
    }
}

impl<T> Guarded<T> {
    pub fn new(inner: T, remote: Arc<Remote>) -> Self {
        Guarded { inner: Arc::new(inner), remote }
    }

    pub fn remote(&self) -> &Arc<Remote> {
        &self.remote
    }

    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T: Send + Sync + 'static> Guarded<T> {
    fn read<R: Send + 'static>(&self, what: &str, f: impl FnOnce(&T) -> Result<R> + Send + 'static) -> Result<R> {
        let inner = Arc::clone(&self.inner);
        let p = &self.remote.policy;
        self.remote.call(what, p.read, p.read_warn_after, move || f(&inner))
    }
}

impl<N: Node + Send + Sync + 'static> Node for Guarded<N> {
    fn json_rpc(&self, method: &str, params: Value) -> Result<Value> {
        let m = method.to_owned();
        self.read(&format!("json_rpc {method}"), move |n| n.json_rpc(&m, params))
    }

    fn endpoint(&self, path: &str, body: Value) -> Result<Value> {
        let p = path.to_owned();
        self.read(&format!("endpoint {path}"), move |n| n.endpoint(&p, body))
    }

    fn count(&self) -> Result<u64> {
        self.read("get_block_count", |n| n.count())
    }

    fn block(&self, height: u64) -> Result<Block> {
        self.read(&format!("get_block {height}"), move |n| n.block(height))
    }

    fn hash_at(&self, height: u64) -> Result<Hash> {
        self.read(&format!("get_block_header_by_height {height}"), move |n| n.hash_at(height))
    }
}

impl<L: Lez + Send + Sync + 'static> Lez for Guarded<L> {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        let p = &self.remote.policy;
        // The lane is held for this one transaction, and for no longer than
        // its timeout: a send whose reply is lost frees it when the caller
        // gives up, not when (if ever) the call ends.
        let Some(_lane) = self.remote.lane.acquire(p.lane_wait) else {
            return Err(format!(
                "{}: another transaction has been in flight for over {} s: not answering, this one not sent",
                self.remote.name,
                p.lane_wait.as_secs()
            ));
        };
        let inner = Arc::clone(&self.inner);
        self.remote.call("send", p.send, p.send_warn_after, move || {
            inner.send(accounts, root, signers, message, actor_programs)
        })
    }

    fn account(&self, id: &str) -> Result<Value> {
        let id = id.to_owned();
        self.read("get_account_public", move |l| l.account(&id))
    }

    fn wallet_open(&self) -> Result<Option<bool>> {
        self.read("list_accounts", |l| l.wallet_open())
    }

    fn now_ms(&self) -> Result<u64> {
        // The wall clock: nothing remote.
        self.inner.now_ms()
    }
}

/// Whether `e` says a module did not answer (or could not be reached): what a
/// retry may cure, unlike a refusal.
pub fn is_unreachable(e: &str) -> bool {
    [
        "no answer within",
        "not answering",
        "was lost",
        "in flight for over",
        "object_unavailable",
        "failed to acquire remote object",
        "timed out",
        "timeout",
        "busy:",
    ]
    .iter()
    .any(|m| e.contains(m))
}
