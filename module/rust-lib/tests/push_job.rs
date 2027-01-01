//! The push job: a call that sends a thousand transactions does not hold up
//! the module's other calls.
//!
//! `push_headers` starts a job on its own thread; `push_status` reads its
//! progress from memory; one push runs at a time; `push_cancel` stops it
//! after the transaction in flight; an error stops it and stays in the
//! status. The LEZ here is slow on purpose: each `send` waits for a permit
//! the test hands out (or for a delay), as a sequencer's block does, while
//! reads (`account`) answer at once. (The real `lez_core` serializes its
//! reads behind the send in flight: that is its limit, and the module's
//! reads wait for one transaction, no more: module/README.md.)
//!
//! `cargo test --no-default-features --test push_job`

use std::{
    collections::BTreeMap,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

use monero_attestation_module::{
    duties::Duties,
    guard::{Guarded, Policy, Remote},
    jobs::{run_push, run_push_with, Planned, PushJobs, PushPolicy, ReadGate, MAX_ASIDE},
    state_account, AccountId, Block, Config, Lez, MoneroAttestation, Node, Result,
};
use monero_attestation_types::{
    applies,
    devnet::{self, Relay},
    record_account, Attestation, AttestationMessage, Checkpoint, PowMode, Write,
};
use monero_lightclient::{store::Partial, Hash};
use serde_json::{json, Value};

const ATT: AccountId = *b"attestationattestationattestatio";
const RELAYER: AccountId = [7; 32];

/// The headers one test pushes.
const HEADERS: u64 = 6;

/// How the LEZ's sends behave.
#[derive(Default)]
struct Pace {
    /// Sends the test has let through.
    permits: u64,
    /// Sends begun (waiting or through).
    begun: u64,
    /// The send, counting from 1, that fails.
    fail_at: Option<u64>,
    /// From this send on, a send never answers: it waits until `release`.
    hang_from: Option<u64>,
    /// This send lands, and its reply is lost: it waits until `release`.
    drop_reply_at: Option<u64>,
    /// Reads (`account`) never answer until `release`.
    hang_reads: bool,
    /// The calls that waited have been let go (they end with an error).
    released: bool,
}

#[derive(Clone)]
struct SlowLez {
    store: Arc<Mutex<Store>>,
    pace: Arc<(Mutex<Pace>, Condvar)>,
    now: u64,
}

#[derive(Default)]
struct Store {
    root: Vec<u8>,
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    submitted: u64,
}

impl SlowLez {
    fn new(att: &Attestation, now: u64) -> Self {
        let store = Store {
            root: borsh::to_vec(&att.head()).unwrap(),
            records: att.records().into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
            submitted: 0,
        };
        SlowLez { store: Arc::new(Mutex::new(store)), pace: Arc::default(), now }
    }

    /// Let `n` more sends through.
    fn permit(&self, n: u64) {
        self.pace.0.lock().unwrap().permits += n;
        self.pace.1.notify_all();
    }

    fn fail_at(&self, n: u64) {
        self.pace.0.lock().unwrap().fail_at = Some(n);
    }

    /// From send `n` on, sends never answer, until `release`.
    fn hang_from(&self, n: u64) {
        self.pace.0.lock().unwrap().hang_from = Some(n);
    }

    /// Send `n` lands on LEZ but its reply is lost, until `release`.
    fn drop_reply_at(&self, n: u64) {
        self.pace.0.lock().unwrap().drop_reply_at = Some(n);
    }

    fn hang_reads(&self) {
        self.pace.0.lock().unwrap().hang_reads = true;
    }

    /// LEZ is back: what waited ends (with an error: the callers gave up),
    /// and nothing hangs from now on.
    fn release(&self) {
        let mut p = self.pace.0.lock().unwrap();
        p.hang_from = None;
        p.drop_reply_at = None;
        p.hang_reads = false;
        p.released = true;
        self.pace.1.notify_all();
    }

    /// Wait, holding nothing, until `release` (at most 30 s: a test that
    /// forgot it ends).
    fn park(&self) -> Result<Value> {
        let (lock, cv) = &*self.pace;
        let mut p = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !p.released {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            p = cv.wait_timeout(p, left).unwrap().0;
        }
        Err("lez_core: the call was dropped".into())
    }

    /// Wait until `n` sends have begun.
    fn begun(&self, n: u64) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.pace.0.lock().unwrap().begun < n {
            assert!(Instant::now() < deadline, "the job never began send {n}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn submitted(&self) -> u64 {
        self.store.lock().unwrap().submitted
    }

    fn apply(&self, declared: &[(String, String)], m: AttestationMessage) -> Result<()> {
        let claims = m.claims().ok_or("no claims")?.to_vec();
        let program = hex::encode(ATT);
        assert_eq!(declared[0], (hex::encode(state_account(&ATT)), program.clone()));
        let mut s = self.store.lock().unwrap();
        for c in &claims {
            if !declared.contains(&(hex::encode(record_account(&ATT, &c.key)), program.clone())) {
                return Err(format!("record {:02x?} not declared", c.key));
            }
            if c.value.as_ref() != s.records.get(&c.key) {
                return Err(format!("claim on {:02x?} is stale", c.key));
            }
        }
        let mut att = Attestation::partial(borsh::from_slice(&s.root).unwrap());
        for c in &claims {
            att.load(&c.key, c.value.as_deref()).map_err(|e| format!("{e:?}"))?;
        }
        att.make_strict();
        let AttestationMessage::Submit { now, header, tx_root, tx_count, .. } = m else {
            return Err(format!("the push sends only Submit here, not {m:?}"));
        };
        att.submit_header(&header, &tx_root, tx_count, now).map_err(|e| format!("{e:?}"))?;
        let mut changes = Vec::new();
        att.changes(&mut changes);
        for (key, _, write) in applies(&claims, changes).map_err(|k| format!("unclaimed {k:02x?}"))? {
            match write {
                Write::Keep => {}
                Write::Put(v) => {
                    s.records.insert(key, v);
                }
                Write::Delete => {
                    s.records.remove(&key);
                }
            }
        }
        s.root = borsh::to_vec(&att.head()).unwrap();
        s.submitted += 1;
        Ok(())
    }
}

impl Lez for SlowLez {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        _signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        assert_eq!(root, 0);
        // A sequencer's block: wait for the permit, holding nothing else.
        let drop_reply = {
            let (lock, cv) = &*self.pace;
            let mut p = lock.lock().unwrap();
            p.begun += 1;
            let n = p.begun;
            if p.fail_at == Some(n) {
                return Err("lez_core: not sent: the sequencer refused".into());
            }
            if p.hang_from.is_some_and(|from| n >= from) {
                drop(p);
                return self.park();
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            while p.permits == 0 {
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "no permit for send {n}: the test hung");
                p = cv.wait_timeout(p, left).unwrap().0;
            }
            p.permits -= 1;
            p.drop_reply_at == Some(n)
        };
        let declared: Vec<(String, String)> = accounts.into_iter().zip(actor_programs).collect();
        self.apply(&declared, borsh::from_slice(&message).map_err(|e| e.to_string())?)?;
        if drop_reply {
            return self.park();
        }
        Ok(json!({ "success": true }))
    }

    fn now_ms(&self) -> Result<u64> {
        Ok(self.now)
    }

    fn account(&self, id: &str) -> Result<Value> {
        if self.pace.0.lock().unwrap().hang_reads {
            self.park()?;
        }
        let s = self.store.lock().unwrap();
        let data = if id == hex::encode(state_account(&ATT)) {
            Some(s.root.clone())
        } else {
            s.records.iter().find(|(k, _)| hex::encode(record_account(&ATT, k)) == id).map(|(_, v)| v.clone())
        };
        Ok(match data {
            Some(d) => {
                json!({ "nonce": "0", "actor_states": [{ "program": hex::encode(ATT), "data": hex::encode(d) }] })
            }
            None => Value::Null,
        })
    }
}

/// The devnet chain as the node.
#[derive(Clone)]
struct DevNode {
    relay: Arc<Mutex<Relay>>,
    /// Panics on `count`, to see a job's panic end as its error.
    panics: bool,
}

impl Node for DevNode {
    fn json_rpc(&self, method: &str, _: Value) -> Result<Value> {
        Err(format!("devnet: no {method}"))
    }

    fn endpoint(&self, path: &str, _: Value) -> Result<Value> {
        Err(format!("devnet: no {path}"))
    }

    fn count(&self) -> Result<u64> {
        assert!(!self.panics, "the node fell over");
        Ok(self.relay.lock().unwrap().chain.tip().height + 1)
    }

    fn block(&self, height: u64) -> Result<Block> {
        let r = self.relay.lock().unwrap();
        let hash = *r.chain.main_hash(height).ok_or("no such block")?;
        let (header, leaves) = r.block(&hash).ok_or("a checkpoint block")?;
        Ok(Block { height, hash, header: header.to_vec(), tx_hashes: leaves.to_vec() })
    }

    fn hash_at(&self, height: u64) -> Result<Hash> {
        self.relay.lock().unwrap().chain.main_hash(height).copied().ok_or(format!("no block {height}"))
    }
}

/// An `Unchecked` attestation at the devnet's checkpoint, and a node
/// [`HEADERS`] blocks ahead of it: one `Submit` a header.
struct Fixture {
    lez: SlowLez,
    node: DevNode,
    tip: u64,
    jobs: Arc<PushJobs>,
    duties: Arc<Mutex<Duties>>,
    seen: Arc<Mutex<monero_attestation_module::duties::DutyState>>,
}

impl Fixture {
    fn new() -> Self {
        let cp: Checkpoint = devnet::checkpoint();
        let tip = *cp.entries.last().unwrap();
        let now = (tip.timestamp + (HEADERS + 2) * devnet::BLOCK_TIME) * 1000;
        let att = cp.start(PowMode::Unchecked, now).unwrap();
        let relay = Arc::new(Mutex::new(Relay::at(&cp)));
        for _ in 0..HEADERS {
            relay.lock().unwrap().next(&[]);
        }
        Fixture {
            lez: SlowLez::new(&att, now),
            node: DevNode { relay, panics: false },
            tip: tip.height,
            jobs: Arc::default(),
            duties: Arc::default(),
            seen: Arc::default(),
        }
    }

    fn chain(&self) -> MoneroAttestation<DevNode, SlowLez> {
        MoneroAttestation {
            node: self.node.clone(),
            lez: self.lez.clone(),
            config: Config {
                network: "mainnet".into(),
                account: hex::encode(RELAYER),
                attestation: hex::encode(ATT),
                ..Config::default()
            },
        }
    }

    /// [`Fixture::chain`] with every call out bounded, as the module makes
    /// them, by `remote`s with short limits.
    fn guarded_chain(&self, policy: Policy) -> MoneroAttestation<Guarded<DevNode>, Guarded<SlowLez>> {
        let c = self.chain();
        MoneroAttestation {
            node: Guarded::new(c.node, Arc::new(Remote::new("monero_node_module", policy.clone()).logging_to(|_| {}))),
            lez: Guarded::new(c.lez, Arc::new(Remote::new("lez_core", policy).logging_to(|_| {}))),
            config: c.config,
        }
    }

    /// [`Fixture::push`] with a guarded chain and a policy for the job.
    fn push_guarded(
        &self,
        chain: MoneroAttestation<Guarded<DevNode>, Guarded<SlowLez>>,
        policy: PushPolicy,
    ) -> (u64, thread::JoinHandle<()>) {
        let job = self.jobs.start().expect("no push is running");
        let (jobs, duties, seen) = (self.jobs.clone(), self.duties.clone(), self.seen.clone());
        let to = self.tip + 100;
        let handle = thread::spawn(move || run_push_with(&jobs, job, &chain, &duties, &seen, to, &policy));
        (job, handle)
    }

    /// Start a push of every header, as `push_headers` does: a job id, and
    /// the thread that runs it.
    fn push(&self, to_height: u64) -> (u64, thread::JoinHandle<()>) {
        let job = self.jobs.start().expect("no push is running");
        let (jobs, duties, seen, chain) = (self.jobs.clone(), self.duties.clone(), self.seen.clone(), self.chain());
        let handle = thread::spawn(move || run_push(&jobs, job, &chain, &duties, &seen, to_height));
        (job, handle)
    }

    fn status(&self) -> Value {
        self.jobs.status()
    }

    /// Wait for the status to say `what` of `field`.
    fn until(&self, field: &str, what: Value) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let s = self.status();
            if s[field] == what {
                return s;
            }
            assert!(Instant::now() < deadline, "{field} never became {what}: {s}");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

/// How long a read may take while the job is stuck in a send: nothing the job
/// holds is waited for, so it is far under the seconds the send takes.
const IMMEDIATELY: Duration = Duration::from_millis(500);

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let r = f();
    (r, t.elapsed())
}

#[test]
fn reads_answer_while_a_push_sends_and_the_status_counts_up() {
    let f = Fixture::new();
    let reader = f.chain();
    let (job, push) = f.push(f.tip + 100);

    // The job is in its first send, which waits for a permit: it holds no
    // lock a read needs. The plan is known.
    f.lez.begun(1);
    let s = f.until("state", json!("running"));
    assert_eq!((s["job"].clone(), s["total"].clone(), s["sent"].clone()), (json!(job), json!(HEADERS), json!(0)));
    assert_eq!(s["running"], true);
    assert_eq!(s["heightsDone"], json!({ "from": f.tip + 1, "to": f.tip + 1 }));
    assert_eq!(f.jobs.wait_planned(job, Duration::from_millis(1)), Planned::Total(HEADERS));

    for _ in 0..20 {
        let (status, took) = timed(|| f.status());
        assert!(took < IMMEDIATELY, "push_status took {took:?}");
        assert_eq!(status["sent"], 0);
        let (hs, took) = timed(|| reader.headers(&ATT, f.tip, f.tip + 1).unwrap());
        assert!(took < IMMEDIATELY, "headers took {took:?}");
        assert_eq!(hs.len(), 2);
        let (head, took) = timed(|| reader.head(&ATT).unwrap());
        assert!(took < IMMEDIATELY, "attestation took {took:?}");
        assert_eq!(head.chain.tip.height, f.tip, "nothing is on LEZ yet");
    }

    // Each permit is a transaction in a block: the status counts up, and the
    // reads still answer between them.
    for done in 1..=3u64 {
        f.lez.permit(1);
        let s = f.until("sent", json!(done));
        assert_eq!(s["transactions"], done);
        assert_eq!(s["remaining"], HEADERS - done);
        assert_eq!(s["heightsDone"], json!({ "from": f.tip + 1, "to": f.tip + 1 + done }));
        assert!(s["rate"].as_f64().is_some_and(|r| r > 0.0), "{s}");
        assert!(s["elapsedMs"].as_u64().is_some());
        assert_eq!(s["failed"], 0);
        let (head, took) = timed(|| reader.head(&ATT).unwrap());
        assert!(took < IMMEDIATELY, "attestation took {took:?}");
        assert_eq!(head.chain.tip.height, f.tip + done);
    }
    assert_eq!(f.status()["running"], true);

    f.lez.permit(HEADERS);
    push.join().unwrap();
    let s = f.status();
    assert_eq!((s["state"].clone(), s["running"].clone()), (json!("done"), json!(false)));
    assert_eq!(
        (s["total"].clone(), s["sent"].clone(), s["remaining"].clone()),
        (json!(HEADERS), json!(HEADERS), json!(0))
    );
    assert_eq!(s["transactions"], HEADERS);
    assert!(s["finishedAt"].as_u64() >= s["startedAt"].as_u64());
    assert_eq!(s["lastError"], Value::Null);
    assert_eq!(f.lez.submitted(), HEADERS);
    assert_eq!(reader.head(&ATT).unwrap().chain.tip.height, f.tip + HEADERS);
}

#[test]
fn one_push_at_a_time() {
    let f = Fixture::new();
    let (job, push) = f.push(f.tip + 100);
    f.lez.begun(1);
    // A second push is refused with the running one's status.
    let running = f.jobs.start().unwrap_err();
    assert_eq!(
        (running["job"].clone(), running["running"].clone(), running["total"].clone()),
        (json!(job), json!(true), json!(HEADERS))
    );
    assert!(f.jobs.running());
    f.lez.permit(HEADERS);
    push.join().unwrap();
    assert!(!f.jobs.running());
    // Then another may start: nothing is missing, it ends at once.
    let (next, push) = f.push(f.tip + 100);
    assert_eq!(next, job + 1);
    push.join().unwrap();
    let s = f.status();
    assert_eq!(
        (s["job"].clone(), s["state"].clone(), s["total"].clone(), s["sent"].clone()),
        (json!(next), json!("done"), json!(0), json!(0))
    );
}

#[test]
fn a_push_is_cancelled_after_the_transaction_in_flight() {
    let f = Fixture::new();
    assert!(!f.jobs.cancel(), "nothing runs: nothing to cancel");
    let (_, push) = f.push(f.tip + 100);
    f.lez.begun(1);
    assert!(f.jobs.cancel());
    let s = f.status();
    assert_eq!((s["running"].clone(), s["cancelling"].clone()), (json!(true), json!(true)));
    // The transaction in flight lands; no other is sent.
    f.lez.permit(1);
    push.join().unwrap();
    let s = f.status();
    assert_eq!(
        (s["state"].clone(), s["running"].clone(), s["sent"].clone()),
        (json!("cancelled"), json!(false), json!(1))
    );
    assert_eq!(s["remaining"], HEADERS - 1);
    assert_eq!(s["cancelling"], false);
    assert_eq!(f.lez.submitted(), 1);
    assert!(!f.jobs.cancel(), "it has ended");

    // What was sent stays sent: the next push goes on from it.
    let (_, push) = f.push(f.tip + 100);
    f.lez.permit(HEADERS);
    push.join().unwrap();
    let s = f.status();
    assert_eq!(
        (s["state"].clone(), s["total"].clone(), s["sent"].clone()),
        (json!("done"), json!(HEADERS - 1), json!(HEADERS - 1))
    );
    assert_eq!(s["heightsDone"], json!({ "from": f.tip + 2, "to": f.tip + 1 + HEADERS }));
    assert_eq!(f.lez.submitted(), HEADERS);
}

#[test]
fn a_push_steps_aside_for_a_person_and_goes_on_when_they_are_done() {
    let f = Fixture::new();
    let (_, push) = f.push(f.tip + 100);
    f.lez.begun(1);
    assert_eq!(f.status()["asideMs"], Value::Null);
    f.jobs.step_aside(Duration::from_secs(20));
    assert!(f.status()["asideMs"].as_u64().is_some_and(|ms| ms > 15_000), "{}", f.status());
    // Every transaction may land: the one in flight does, and no other is begun.
    f.lez.permit(HEADERS);
    let sent = Instant::now();
    while f.status()["sent"] != 1 {
        assert!(sent.elapsed() < Duration::from_secs(10), "{}", f.status());
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!((f.lez.submitted(), f.status()["running"].clone()), (1, json!(true)));
    // The person is done: the rest goes.
    f.jobs.step_aside(Duration::ZERO);
    push.join().unwrap();
    assert_eq!((f.status()["state"].clone(), f.lez.submitted()), (json!("done"), HEADERS));
}

#[test]
fn stepping_aside_ends_by_itself_and_never_outlasts_a_cancel() {
    // Nobody asks again (the app is gone): the push goes on.
    let f = Fixture::new();
    f.lez.permit(HEADERS);
    f.jobs.step_aside(Duration::from_millis(200));
    let (_, push) = f.push(f.tip + 100);
    push.join().unwrap();
    assert_eq!(f.status()["state"], "done");
    // However long is asked for, it is bounded.
    f.jobs.step_aside(Duration::from_secs(86_400));
    assert!(f.jobs.aside().unwrap() <= MAX_ASIDE);

    let f = Fixture::new();
    f.jobs.step_aside(Duration::from_secs(20));
    let (_, push) = f.push(f.tip + 100);
    assert!(f.jobs.cancel());
    let (_, took) = timed(|| push.join().unwrap());
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!((f.status()["state"].clone(), f.lez.submitted()), (json!("cancelled"), 0));
}

#[test]
fn an_error_stops_the_push_and_stays_in_the_status() {
    let f = Fixture::new();
    f.lez.fail_at(3);
    f.lez.permit(HEADERS);
    let (job, push) = f.push(f.tip + 100);
    push.join().unwrap();
    let s = f.status();
    assert_eq!(
        (s["job"].clone(), s["state"].clone(), s["running"].clone()),
        (json!(job), json!("failed"), json!(false))
    );
    assert_eq!((s["sent"].clone(), s["transactions"].clone(), s["failed"].clone()), (json!(2), json!(2), json!(1)));
    assert_eq!(s["remaining"], HEADERS - 2);
    let e = s["lastError"].as_str().unwrap();
    assert!(e.contains("the sequencer refused") && e.contains(&format!("header {}", f.tip + 3)), "{e}");
    assert_eq!(s["heightsDone"], json!({ "from": f.tip + 1, "to": f.tip + 3 }));
    // A failed push is over: another may start, and a clean one clears the error.
    f.lez.permit(HEADERS);
    let (_, push) = f.push(f.tip + 100);
    push.join().unwrap();
    let s = f.status();
    assert_eq!(
        (s["state"].clone(), s["lastError"].clone(), s["failed"].clone()),
        (json!("done"), Value::Null, json!(0))
    );
}

#[test]
fn a_panic_ends_the_job_with_an_error_and_before_its_plan_it_is_the_calls() {
    // The node falls over before the plan: the job ends, and the call that
    // waits for the plan gets the error.
    let mut f = Fixture::new();
    f.node.panics = true;
    let (job, push) = f.push(f.tip + 100);
    push.join().unwrap();
    let s = f.status();
    assert_eq!((s["state"].clone(), s["running"].clone()), (json!("failed"), json!(false)));
    assert!(s["lastError"].as_str().unwrap().contains("panicked"), "{s}");
    assert!(matches!(f.jobs.wait_planned(job, Duration::from_secs(1)), Planned::Failed(e) if e.contains("panicked")));
    assert_eq!(s["total"], Value::Null);
    assert_eq!(s["heightsDone"], Value::Null);
}

#[test]
fn a_push_steps_aside_for_the_reads_that_wait() {
    let gate = ReadGate::new();
    assert!(gate.wait_idle(Duration::from_millis(1)));
    let read = gate.enter();
    assert_eq!(gate.reads(), 1);
    // A busy gate holds a sender back, but only so long.
    let (idle, took) = timed(|| gate.wait_idle(Duration::from_millis(50)));
    assert!(!idle && took >= Duration::from_millis(40));
    thread::scope(|s| {
        let waiter = s.spawn(|| timed(|| gate.wait_idle(Duration::from_secs(20))));
        thread::sleep(Duration::from_millis(50));
        drop(read);
        let (idle, took) = waiter.join().unwrap();
        assert!(idle && took < Duration::from_secs(5), "{took:?}");
    });
    assert_eq!(gate.reads(), 0);
}

/// Limits of a test: a call that gets no answer is given up in a fraction
/// of a second.
fn quick() -> Policy {
    Policy {
        read: Duration::from_millis(300),
        send: Duration::from_millis(300),
        lane_wait: Duration::from_millis(200),
        read_warn_after: Duration::from_millis(100),
        send_warn_after: Duration::from_millis(100),
        warn_every: Duration::from_millis(100),
        max_outstanding: 16,
    }
}

fn two_tries() -> PushPolicy {
    PushPolicy { attempts: 2, backoff: Duration::from_millis(150), lock_wait: Duration::from_secs(2) }
}

/// Poll the status until `done` says so, checking that each answer is at
/// once; the statuses seen.
fn watch(f: &Fixture, mut done: impl FnMut(&Value) -> bool) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = Vec::new();
    loop {
        let (s, took) = timed(|| f.status());
        assert!(took < Duration::from_millis(100), "push_status took {took:?}: {s}");
        let end = done(&s);
        seen.push(s);
        if end {
            return seen;
        }
        assert!(Instant::now() < deadline, "the status never said what was waited for: {}", seen.last().unwrap());
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_send_that_never_answers_ends_the_push_as_failed_and_the_status_answers_at_once() {
    let f = Fixture::new();
    f.lez.permit(HEADERS);
    // The first send lands; every send after it waits for ever.
    f.lez.hang_from(2);
    let chain = f.guarded_chain(quick());
    let (lez, node) = (chain.lez.remote().clone(), chain.node.remote().clone());
    let (job, push) = f.push_guarded(chain, two_tries());

    let seen = watch(&f, |s| s["running"] == false);
    let s = seen.last().unwrap();
    assert_eq!((s["job"].clone(), s["state"].clone()), (json!(job), json!("failed")));
    let e = s["lastError"].as_str().unwrap();
    assert!(e.contains("no answer within") && e.contains("gave up after 2 tries in a row"), "{e}");
    assert_eq!((s["sent"].clone(), s["failed"].clone(), s["retries"].clone()), (json!(1), json!(1), json!(1)));
    // The pause before the second try was shown, with why and for how long.
    let retry =
        seen.iter().map(|s| s["retry"].clone()).find(|r| !r.is_null()).expect("the retry was never in the status");
    assert_eq!((retry["attempt"].clone(), retry["of"].clone()), (json!(1), json!(2)));
    assert!(retry["error"].as_str().unwrap().contains("no answer within"), "{retry}");
    assert!(retry["nextInMs"].as_u64().unwrap() <= 150);
    assert_eq!(s["retry"], Value::Null, "an ended job waits for nothing");
    push.join().unwrap();
    // The lane is not held by a call whose caller gave up, and the calls
    // that wait are counted until LEZ lets them go.
    assert!(!lez.lane().busy());
    assert_eq!(lez.outstanding(), 2);
    assert_eq!(node.outstanding(), 0);

    // LEZ is back: what waited ends, and a new push goes on from the first
    // header.
    f.lez.release();
    let deadline = Instant::now() + Duration::from_secs(5);
    while lez.outstanding() > 0 {
        assert!(Instant::now() < deadline, "the abandoned calls never ended");
        thread::sleep(Duration::from_millis(5));
    }
    f.lez.permit(HEADERS);
    let (next, push) = f.push_guarded(f.guarded_chain(quick()), two_tries());
    push.join().unwrap();
    let s = f.status();
    assert_eq!(
        (s["job"].clone(), s["state"].clone(), s["lastError"].clone()),
        (json!(next), json!("done"), Value::Null)
    );
    assert_eq!((s["total"].clone(), s["sent"].clone()), (json!(HEADERS - 1), json!(HEADERS - 1)));
    assert_eq!(f.lez.submitted(), HEADERS);
}

#[test]
fn a_reply_lost_mid_push_is_retried_from_what_is_on_lez() {
    let f = Fixture::new();
    f.lez.permit(HEADERS * 2);
    // Send 3 lands on LEZ and its reply never comes.
    f.lez.drop_reply_at(3);
    let (job, push) = f.push_guarded(f.guarded_chain(quick()), two_tries());

    let seen = watch(&f, |s| s["running"] == false);
    push.join().unwrap();
    let s = seen.last().unwrap();
    assert_eq!(
        (s["job"].clone(), s["state"].clone(), s["lastError"].clone()),
        (json!(job), json!("done"), Value::Null)
    );
    // It said it was trying again, then went on without sending header 3 twice.
    let retry =
        seen.iter().map(|s| s["retry"].clone()).find(|r| !r.is_null()).expect("the retry was never in the status");
    assert!(retry["error"].as_str().unwrap().contains("no answer within"), "{retry}");
    assert_eq!(s["retries"], 1);
    assert_eq!(
        (s["total"].clone(), s["sent"].clone(), s["remaining"].clone()),
        (json!(HEADERS), json!(HEADERS), json!(0))
    );
    assert_eq!(s["heightsDone"], json!({ "from": f.tip + 1, "to": f.tip + 1 + HEADERS }));
    assert_eq!(f.lez.submitted(), HEADERS, "every header once");
    f.lez.release();
}

#[test]
fn a_push_cancelled_while_it_waits_to_try_again_ends_at_once() {
    let f = Fixture::new();
    f.lez.hang_from(1);
    let policy = PushPolicy { attempts: 5, backoff: Duration::from_secs(30), lock_wait: Duration::from_secs(2) };
    let (_, push) = f.push_guarded(f.guarded_chain(quick()), policy);
    watch(&f, |s| !s["retry"].is_null());
    assert!(f.jobs.cancel());
    let (_, took) = timed(|| push.join().unwrap());
    assert!(took < Duration::from_secs(5), "the pause was not cut short: {took:?}");
    // A cancelled push that failed on its way shows the error, not a retry.
    let s = f.status();
    assert_eq!(s["running"], false);
    assert_eq!(s["retry"], Value::Null);
    f.lez.release();
}

#[test]
fn the_duties_pass_gets_errors_not_a_hang_while_reads_get_no_answer() {
    let f = Fixture::new();
    f.lez.hang_reads();
    let chain = f.guarded_chain(quick());
    let mut duties = Duties::default();
    let (out, took) = timed(|| chain.tick(&mut duties));
    assert!(took < Duration::from_secs(3), "the pass hung for {took:?}");
    let (events, errors) = out;
    assert!(events.is_empty());
    assert!(errors.iter().any(|e| e.contains("no answer within")), "{errors:?}");
    // The reads are answered again, and the next pass is clean.
    f.lez.release();
    let (events, errors) = chain.tick(&mut duties);
    assert!((events.is_empty() && errors.is_empty()), "{events:?} {errors:?}");
}

#[test]
fn a_send_waits_for_the_lane_a_while_and_then_says_why_it_did_not_send() {
    let f = Fixture::new();
    f.lez.hang_from(1);
    let chain = f.guarded_chain(Policy { send: Duration::from_millis(600), ..quick() });
    let lez = chain.lez.clone();
    // The first send holds the lane while it waits for an answer.
    let first = thread::spawn({
        let lez = lez.clone();
        move || lez.send(vec![], 0, vec![], vec![], vec![])
    });
    thread::sleep(Duration::from_millis(100));
    assert!(lez.remote().lane().busy());
    let (second, took) = timed(|| lez.send(vec![], 0, vec![], vec![], vec![]));
    let e = second.unwrap_err();
    assert!(e.contains("in flight for over") && took < Duration::from_millis(500), "{e} after {took:?}");
    // The first is given up at its limit, which frees the lane.
    let e = first.join().unwrap().unwrap_err();
    assert!(e.contains("no answer within"), "{e}");
    assert!(!lez.remote().lane().busy());
    f.lez.release();
}

/// A job, planned for `total` headers from height 100, with the clock of the
/// test: the instant of the plan, and a status as of `secs` after it.
fn planned_job(total: u64) -> (PushJobs, u64, Instant) {
    let jobs = PushJobs::default();
    let job = jobs.start().unwrap();
    let t0 = Instant::now();
    jobs.planned(job, 100, total);
    (jobs, job, t0)
}

fn at(t0: Instant, secs: u64) -> Instant {
    t0 + Duration::from_secs(secs)
}

#[test]
fn no_time_left_is_given_before_there_are_enough_sends() {
    let (jobs, job, t0) = planned_job(603);
    // Two sends, even 12 s in: too few to call a pace.
    jobs.sent_at(job, 108, at(t0, 4));
    jobs.sent_at(job, 116, at(t0, 8));
    let s = jobs.status_at(at(t0, 12));
    assert_eq!((s["recentRate"].clone(), s["etaMs"].clone()), (Value::Null, Value::Null), "{s}");
    assert!(s["rate"].as_f64().is_some_and(|r| r > 0.0), "the average since the start is still given: {s}");
    // The third, but over under 10 s: noise.
    let (jobs, job, t0) = planned_job(603);
    for (secs, upto) in [(2, 108), (4, 116), (6, 124)] {
        jobs.sent_at(job, upto, at(t0, secs));
    }
    let s = jobs.status_at(at(t0, 6));
    assert_eq!((s["recentRate"].clone(), s["etaMs"].clone()), (Value::Null, Value::Null), "{s}");
    // Three sends over 12 s: 24 headers, 2 a second, 579 left.
    let (jobs, job, t0) = planned_job(603);
    for (secs, upto) in [(4, 108), (8, 116), (12, 124)] {
        jobs.sent_at(job, upto, at(t0, secs));
    }
    let s = jobs.status_at(at(t0, 12));
    assert_eq!(s["recentRate"].as_f64(), Some(2.0), "{s}");
    assert_eq!(s["etaMs"].as_u64(), Some(289_500), "{s}");
    assert_eq!((s["sent"].clone(), s["remaining"].clone()), (json!(24), json!(579)));
}

#[test]
fn the_time_left_follows_the_pace_now_not_the_average_since_the_start() {
    // 8 headers every 5 s for a minute (1.6 a second), then every 30 s
    // (0.267 a second): the push slows to a sixth.
    let (jobs, job, t0) = planned_job(603);
    let mut upto = 100;
    for i in 1..=12 {
        upto += 8;
        jobs.sent_at(job, upto, at(t0, 5 * i));
    }
    let s = jobs.status_at(at(t0, 60));
    assert_eq!(s["recentRate"].as_f64(), Some(1.6), "{s}");
    let mut etas = Vec::new();
    for i in 1..=12 {
        upto += 8;
        jobs.sent_at(job, upto, at(t0, 60 + 30 * i));
        let s = jobs.status_at(at(t0, 60 + 30 * i));
        etas.push((s["etaMs"].as_u64().unwrap(), s["recentRate"].as_f64().unwrap(), s["rate"].as_f64().unwrap()));
    }
    // A minute into the slow pace, the pace is the slow one (8 in 30 s: the
    // window holds two sends).
    let (eta, recent, average) = etas[3];
    assert!((recent - 8.0 / 30.0).abs() < 0.01, "{etas:?}");
    // The average since the start still believes the fast minute; the recent
    // pace does not, and its time left is what the pace now takes.
    let sent_then = 96 + 8 * 4;
    let avg_eta = (603 - sent_then) as f64 / average * 1000.0;
    assert!(eta as f64 > 2.0 * avg_eta, "recent {eta} ms against the average's {avg_eta} ms");
    assert!((eta as f64 - (603 - sent_then) as f64 / recent * 1000.0).abs() < 1.0, "{etas:?}");
    // Once the pace holds, the time left only falls, a send's worth each: it
    // does not creep up as the old average is worn down.
    for w in etas[4..].windows(2) {
        assert!(w[1].0 < w[0].0, "{etas:?}");
    }
}

#[test]
fn a_push_that_stops_sending_shows_a_longer_time_left_and_a_job_that_ended_none() {
    let (jobs, job, t0) = planned_job(603);
    for (i, upto) in (1..=6).zip((1..).map(|i| 100 + 8 * i)) {
        jobs.sent_at(job, upto, at(t0, 5 * i));
    }
    let eta_at = |secs: u64| jobs.status_at(at(t0, secs))["etaMs"].as_u64();
    // Nothing sent for 40 s: the pace over the last minute falls, and the time
    // left with it (it is not the average's, which has not moved).
    assert!(eta_at(70).unwrap() > 2 * eta_at(30).unwrap(), "{:?} {:?}", eta_at(70), eta_at(30));
    // Nothing sent for a minute: no pace at all, so no time to promise.
    assert_eq!(eta_at(120), None);
    jobs.finish(job, Ok((100, 148)));
    let s = jobs.status_at(at(t0, 500));
    assert_eq!(s["etaMs"], Value::Null, "{s}");
    assert_eq!(s["state"], "done");
}

#[test]
fn a_push_status_names_the_recent_rate() {
    let (jobs, _, _) = planned_job(10);
    let s = jobs.status();
    assert!(s.as_object().unwrap().contains_key("recentRate"), "{s}");
}
