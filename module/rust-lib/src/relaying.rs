//! `autoRelay`: what it does and what it says it does.
//!
//! A pass of the duties claims one batch of headers. That is the pace of a
//! module that is level with the node (Monero adds a block a minute); it is
//! far too slow for one that is behind (a pass is a transaction waiting for
//! its block, with the reads around it, every 20 s or so). So when `autoRelay`
//! is on and the attestation lacks more than a batch, the pass starts the
//! module's one **push job** ([`crate::jobs`]) in automatic mode and goes on
//! with the rest of its duties. The job claims batch after batch, at the pace
//! of a push by hand, and ends when the attestation has what the node had when
//! it began. Then the pass claims a batch again, one a pass.
//!
//! What is the same as a push by hand: the job, its thread, its status
//! (`push_status`, with `auto: true`), its copy of the duties merged back
//! between two transactions, its retries after a call that got no answer, and
//! `push_cancel`. What differs:
//!
//! * it stops when `autoRelay` is switched off, after the transaction in
//!   flight;
//! * it finalizes the claims whose windows ran, between its transactions: it is
//!   the one sender of the account's claims while it runs (a `FinalizeAll` sent
//!   by the pass would change the stake record the next batch is built on, and
//!   refuse it), where a push by hand leaves finalizing to the pass that
//!   follows it;
//! * when it fails, `autoRelay` holds off for a time that doubles with each
//!   failure in a row ([`AutoPolicy`]) and says so, instead of starting
//!   another at once; a failure after progress counts as the first.
//!
//! A pass in the meantime answers disputes (`autoDefend`) and watches
//! (`autoWatch`) as it does during a push by hand: [`PassMode::CatchUp`].
//!
//! [`AutoRelay`] is what `push_status` says of all this (`autoRelay`), from
//! memory: the state, and why it waits if it does.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use serde_json::{json, Value};

use crate::{
    duties::{Duties, DutyState, PassMode, Relayed, TickOut, Wait, WaitWhy},
    jobs::{run_push_as, wall_ms, CatchUpPolicy, PushJobs, PushKind, PushPolicy},
    Lez, MoneroAttestation, Node,
};

/// How `autoRelay` holds off after a catch-up fails, and how the catch-up
/// finalizes.
#[derive(Clone, Debug)]
pub struct AutoPolicy {
    /// The first hold-off; each failure in a row doubles it.
    pub backoff: Duration,
    /// The longest hold-off.
    pub backoff_cap: Duration,
    /// At most how often a catch-up finalizes the claims whose windows ran.
    pub finalize_every: Duration,
}

impl Default for AutoPolicy {
    fn default() -> Self {
        AutoPolicy {
            backoff: Duration::from_secs(20),
            backoff_cap: Duration::from_secs(300),
            finalize_every: Duration::from_secs(20),
        }
    }
}

/// What the last pass found.
#[derive(Clone, Debug)]
enum Found {
    /// The attestation has what the node has.
    Level,
    /// Claiming a batch a pass: `behind` headers were missing after it.
    Relaying { behind: u64 },
    /// It cannot relay, and why.
    Waiting(Wait),
    /// It tried and failed.
    Failed(String),
}

#[derive(Debug, Default)]
struct AutoState {
    /// The last pass's finding, and when (wall clock, ms). None until a pass
    /// has looked since `autoRelay` was switched on.
    found: Option<(Found, u64)>,
    /// A catch-up was cancelled by `push_cancel` while `autoRelay` stayed on:
    /// the pass claims a batch each pass until `autoRelay` is switched off and
    /// on again.
    held: bool,
    /// Failures in a row.
    failures: u32,
    /// No catch-up or batch is started before this.
    not_before: Option<Instant>,
}

/// How a catch-up ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobEnd {
    /// It claimed what it set out to.
    Done,
    /// An error ended it; `progressed`: it had sent headers before.
    Failed { error: String, progressed: bool },
    /// It was stopped; `wanted`: `autoRelay` is still on, so it was
    /// `push_cancel` that stopped it.
    Cancelled { wanted: bool },
}

/// `autoRelay`'s standing, in memory: what the pass found, whether it holds
/// off, and what `push_status` says of it.
#[derive(Default)]
pub struct AutoRelay {
    policy: AutoPolicy,
    state: Mutex<AutoState>,
}

impl AutoRelay {
    pub fn new(policy: AutoPolicy) -> Self {
        AutoRelay { policy, state: Mutex::default() }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AutoState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Forget what it found, and any hold-off: `autoRelay` was switched off, or
    /// pointed at another attestation or account.
    pub fn reset(&self) {
        *self.lock() = AutoState::default();
    }

    /// How long `autoRelay` still holds off after a failure, if it does.
    pub fn holdoff(&self) -> Option<Duration> {
        let left = self.lock().not_before?.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    }

    /// Whether a catch-up was cancelled by hand and is not started again.
    pub fn held(&self) -> bool {
        self.lock().held
    }

    /// A pass found `why` stops it from relaying.
    pub fn note_wait(&self, wait: Wait) {
        self.lock().found = Some((Found::Waiting(wait), wall_ms()));
    }

    /// A pass's finding of relaying.
    pub fn note(&self, relayed: &Relayed) {
        let mut s = self.lock();
        let found = match relayed {
            Relayed::Idle => return,
            Relayed::Level => Found::Level,
            Relayed::Batch { from, to, behind } => match behind.saturating_sub(to - from) {
                0 => Found::Level,
                behind => Found::Relaying { behind },
            },
            // A catch-up starts: it has not succeeded yet, so the failures
            // before it stand (a failing one doubles the pause, each time).
            Relayed::CatchUp { behind, .. } => {
                s.found = Some((Found::Relaying { behind: *behind }, wall_ms()));
                return;
            }
            Relayed::Waiting(w) => Found::Waiting(w.clone()),
            Relayed::Failed(e) => {
                s.failures += 1;
                Found::Failed(e.clone())
            }
        };
        if matches!(found, Found::Level | Found::Relaying { .. }) {
            s.failures = 0;
            s.not_before = None;
        }
        s.found = Some((found, wall_ms()));
    }

    /// A catch-up ended.
    pub fn job_ended(&self, how: JobEnd) {
        let mut s = self.lock();
        match how {
            JobEnd::Done => {
                s.failures = 0;
                s.not_before = None;
                s.found = Some((Found::Level, wall_ms()));
            }
            JobEnd::Failed { error, progressed } => {
                s.failures = if progressed { 1 } else { s.failures + 1 };
                let doubling = 1u32.checked_shl(s.failures.saturating_sub(1)).unwrap_or(u32::MAX);
                let pause = self.policy.backoff.saturating_mul(doubling).min(self.policy.backoff_cap);
                s.not_before = Some(Instant::now() + pause);
                s.found = Some((Found::Failed(error), wall_ms()));
            }
            JobEnd::Cancelled { wanted } => {
                s.held = wanted;
                s.found = None;
            }
        }
    }

    /// `autoRelay`'s part of `push_status`: `{ enabled, state, why, reason,
    /// error, behind, failures, nextInMs, held, at }`, from memory. `state`:
    ///
    /// * `off`: `autoRelay` is off (`why` is `stopping` while a catch-up that
    ///   it started ends its transaction in flight);
    /// * `starting`: on, and no pass has looked yet;
    /// * `catching_up`: a push job started by `autoRelay` runs (`push_status`
    ///   has its `sent`, `total`, `recentRate`, `etaMs`); `behind`: the headers
    ///   it has left;
    /// * `relaying`: claiming a batch each pass, `behind` headers missing
    ///   (`why` is `catch_up_cancelled` if `push_cancel` stopped a catch-up);
    /// * `level`: the attestation has what the node has;
    /// * `waiting`: it cannot relay, `why`: `not_staked`, `stake_not_active`,
    ///   `wallet_closed`, `attestation_unreadable`, `program_refused`,
    ///   `node_unreachable`, `no_account`, `no_attestation` or `manual_push`;
    ///   `reason` says it in words;
    /// * `retrying`: the last try failed, `error` says how, `failures` in a
    ///   row; `nextInMs`: the hold-off left, null if the next pass tries.
    ///
    /// `behind` is null where it is not known; `at` is when the last pass
    /// found what is said (wall clock, ms), null while `starting`.
    pub fn status(&self, enabled: bool, jobs: &PushJobs) -> Value {
        // The push's lock first, then ours: neither is held across the other.
        let kind = jobs.kind();
        let remaining = jobs.remaining();
        let s = self.lock();
        let held_off = s.not_before.map(|t| t.saturating_duration_since(Instant::now())).filter(|d| !d.is_zero());
        let next_in = held_off.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let at = s.found.as_ref().map(|f| f.1);
        let say =
            |state: &str, why: Option<&str>, reason: Option<String>, error: Option<String>, behind: Option<u64>| {
                json!({
                    "enabled": enabled,
                    "state": state,
                    "why": why,
                    "reason": reason,
                    "error": error,
                    "behind": behind,
                    "failures": s.failures,
                    "nextInMs": next_in,
                    "held": s.held,
                    "at": at,
                })
            };
        if !enabled {
            let stopping = kind == PushKind::Auto;
            return say(
                "off",
                stopping.then_some("stopping"),
                stopping.then(|| "an automatic catch-up ends its transaction in flight and stops".to_owned()),
                None,
                None,
            );
        }
        match kind {
            PushKind::Auto => return say("catching_up", None, None, None, remaining),
            PushKind::Manual => {
                return say(
                    "waiting",
                    Some(WaitWhy::ManualPush.code()),
                    Some("a push started by hand runs: autoRelay goes on from the tip when it has ended".into()),
                    None,
                    remaining,
                );
            }
            PushKind::None => {}
        }
        match &s.found {
            None => say("starting", None, None, None, None),
            Some((Found::Level, _)) => say("level", None, None, None, Some(0)),
            Some((Found::Relaying { behind }, _)) => {
                let why = s.held.then_some("catch_up_cancelled");
                let reason = s.held.then(|| "the catch-up was cancelled: one batch is claimed each pass".to_owned());
                say("relaying", why, reason, None, Some(*behind))
            }
            Some((Found::Waiting(w), _)) => say("waiting", Some(w.why.code()), Some(w.reason.clone()), None, None),
            Some((Found::Failed(e), _)) => say("retrying", None, None, Some(e.clone()), None),
        }
    }
}

/// Why the attestation is refused, as the program check says it: its `code`
/// (`unreadable`, `wrong_image_id`, `mutable`, `not_a_program`, or
/// `unchecked` if not checked yet) and `reason`.
#[derive(Clone, Debug)]
pub struct Refusal {
    pub code: String,
    pub reason: String,
}

/// One pass of the duties as the worker runs it: [`MoneroAttestation::tick_as`]
/// in the mode the push job and `autoRelay` ask for, then what that found for
/// `auto`. When more than a batch is missing, `start(job, to_height)` is called
/// to run a push job (the one `push.start_auto()` made) up to `to_height`.
///
/// `refused`: the attestation's program check refuses it: nothing is sent to
/// it, and `autoRelay` waits.
pub fn run_pass<N: Node, L: Lez>(
    chain: &MoneroAttestation<N, L>,
    duties: &mut Duties,
    auto: &AutoRelay,
    push: &PushJobs,
    refused: Option<&Refusal>,
    start: &mut dyn FnMut(u64, u64),
) -> TickOut {
    let on = chain.config.auto_relay;
    let mode = match push.kind() {
        PushKind::Manual => PassMode::Push,
        PushKind::Auto => PassMode::CatchUp,
        PushKind::None if !on => PassMode::Alone,
        PushKind::None if push.aside().is_some() => PassMode::Aside,
        PushKind::None if refused.is_some() || auto.holdoff().is_some() => PassMode::Held,
        PushKind::None if auto.held() => PassMode::Alone,
        PushKind::None => PassMode::Catching,
    };
    if on && mode == PassMode::Held {
        if let Some(r) = refused {
            auto.note_wait(refusal(chain, r));
        }
    }
    let mut out = chain.tick_as(duties, mode);
    if !on {
        return out;
    }
    match out.relayed.clone() {
        Relayed::CatchUp { to_height, .. } => {
            // A push began meanwhile (by hand, with `autoRelay` just switched
            // on): it relays; the pass looks again at the next.
            if let Ok(job) = push.start_auto() {
                auto.note(&out.relayed);
                start(job, to_height);
            }
        }
        Relayed::Waiting(w) if w.why == WaitWhy::AttestationUnreadable => {
            // LEZ's answer to a closed wallet is the answer to a program that
            // is not there: say which it is, if LEZ can be asked.
            let w = refusal_of(chain, "unreadable", &w.reason);
            out.relayed = Relayed::Waiting(w.clone());
            auto.note_wait(w);
        }
        other => auto.note(&other),
    }
    out
}

/// The wait a program check's refusal is.
fn refusal<N: Node, L: Lez>(chain: &MoneroAttestation<N, L>, r: &Refusal) -> Wait {
    refusal_of(chain, &r.code, &r.reason)
}

fn refusal_of<N: Node, L: Lez>(chain: &MoneroAttestation<N, L>, code: &str, reason: &str) -> Wait {
    match code {
        "unreadable" | "unchecked" => {
            if chain.lez.wallet_open() == Ok(Some(false)) {
                Wait::new(
                    WaitWhy::WalletClosed,
                    "LEZ's wallet is closed (or holds no account): nothing can be read from or sent to LEZ until it is open",
                )
            } else {
                Wait::new(WaitWhy::AttestationUnreadable, reason)
            }
        }
        _ => Wait::new(WaitWhy::ProgramRefused, reason),
    }
}

/// Run push job `job` as `autoRelay`'s catch-up, on the calling thread
/// ([`run_push_as`]): it stops when `wanted()` says `autoRelay` is off, and
/// finalizes between its transactions. Then tell `auto` how it ended.
#[allow(clippy::too_many_arguments)]
pub fn run_catch_up<N: Node, L: Lez>(
    jobs: &PushJobs,
    job: u64,
    chain: &MoneroAttestation<N, L>,
    shared: &Mutex<Duties>,
    seen: &Mutex<DutyState>,
    to_height: u64,
    auto: &AutoRelay,
    wanted: &dyn Fn() -> bool,
    policy: &PushPolicy,
) {
    let catch_up = CatchUpPolicy { wanted, finalize_every: auto.policy.finalize_every };
    let result = run_push_as(jobs, job, chain, shared, seen, to_height, policy, Some(&catch_up));
    let how = match (jobs.ended(job), result) {
        (Some(("cancelled", _)), _) => JobEnd::Cancelled { wanted: wanted() },
        (Some((_, sent)), Err(error)) => JobEnd::Failed { error, progressed: sent > 0 },
        (Some(_), Ok(_)) => JobEnd::Done,
        // Replaced by a later job (not possible while this one ran) or still
        // running (not possible: it finished).
        (None, _) => return,
    };
    auto.job_ended(how);
}
