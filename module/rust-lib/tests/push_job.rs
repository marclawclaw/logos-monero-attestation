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
    jobs::{run_push, Planned, PushJobs, ReadGate},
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
        {
            let (lock, cv) = &*self.pace;
            let mut p = lock.lock().unwrap();
            p.begun += 1;
            let n = p.begun;
            if p.fail_at == Some(n) {
                return Err("lez_core: not sent: the sequencer refused".into());
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            while p.permits == 0 {
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "no permit for send {n}: the test hung");
                p = cv.wait_timeout(p, left).unwrap().0;
            }
            p.permits -= 1;
        }
        let declared: Vec<(String, String)> = accounts.into_iter().zip(actor_programs).collect();
        self.apply(&declared, borsh::from_slice(&message).map_err(|e| e.to_string())?)?;
        Ok(json!({ "success": true }))
    }

    fn now_ms(&self) -> Result<u64> {
        Ok(self.now)
    }

    fn account(&self, id: &str) -> Result<Value> {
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
