//! `autoRelay`'s catch-up: a module that is more than a batch behind claims
//! at the pace of a push, not of a pass; what `push_status` says of it.
//!
//! A pass of the duties claims one batch (a transaction waiting for its block,
//! RandomX hashes of the headers, the reads around them). When `autoRelay` is
//! on and the attestation lacks more than a batch, [`run_pass`] starts the
//! module's push job in automatic mode instead; the job claims batch after
//! batch, finalizes the claims whose windows ran between its transactions,
//! stops when `autoRelay` is switched off, and, when it fails, `autoRelay`
//! holds off for a time that doubles. The LEZ here is in memory (it runs every
//! message as the program does) and as slow as a test says: each send waits
//! for its block, holding nothing. RandomX is real, at difficulty 1.
//!
//! `cargo test --no-default-features --test catch_up`

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use monero_attestation_module::{
    duties::{Duties, DutyState, Outcome, PassMode, Relayed, Wait, WaitWhy},
    jobs::{lock_for, run_worker, PushJobs, PushKind, PushPolicy},
    relaying::{run_catch_up, run_pass, AutoPolicy, AutoRelay, Refusal},
    state_account, AccountId, Block, Config, Lez, MoneroAttestation, Node, Result,
};
use monero_attestation_types::{
    applies, burn_account,
    devnet::{self, Relay},
    dry_run, record_account, Attestation, AttestationHead, AttestationMessage, Checkpoint, ClaimId, DisputeId,
    FraudProofParams, Party, PowMode, Settlement, StakeStatus, Write,
};
use monero_lightclient::fraud::StepMachine;
use monero_lightclient::{store::Partial, Hash};
use monero_randomx::{fraud::RandomX, prover::Run};
use serde_json::{json, Value};

const ATT: AccountId = *b"attestationattestationattestatio";
const NATIVE: AccountId = [0; 32];
const R: AccountId = [0x61; 32];
const X: AccountId = [0x64; 32];
const STAKE: u128 = 1_000_000;
const BOND: u128 = 50_000;
const WINDOW: u64 = 60_000;
const RESPONSE: u64 = 30_000;
const SPLIT: u32 = 16;

fn params() -> FraudProofParams {
    FraudProofParams {
        machine: RandomX.id(),
        challenge_window: WINDOW,
        response_window: RESPONSE,
        stake: STAKE,
        burn_bps: 5_000,
        withdraw_delay: 10_000,
        challenger_bond: BOND,
        split: SPLIT,
    }
}

// ---------------------------------------------------------------------------
// LEZ in memory, slow as a test says, safe to share between threads.

#[derive(Default)]
struct Store {
    root: Vec<u8>,
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    balances: BTreeMap<AccountId, u128>,
    /// Messages run, by name, and when.
    log: Vec<(String, Instant)>,
}

/// What a test turns.
#[derive(Default)]
struct Knobs {
    /// How long a send waits for its block (ms), holding nothing.
    send_ms: AtomicU64,
    /// How long a read takes (ms).
    read_ms: AtomicU64,
    reads: AtomicU64,
    /// The wallet is closed: reads answer nothing and nothing is sent.
    closed: AtomicBool,
    /// Sends fail with this, if set.
    fail: Mutex<Option<String>>,
    /// The node does not answer.
    node_down: AtomicBool,
    /// The wallet refuses every `FinalizeAll`, as a simulation that runs out
    /// of cycles (nothing is sent).
    refuse_finalize: AtomicBool,
}

#[derive(Clone)]
struct ChainLez {
    s: Arc<Mutex<Store>>,
    clock: Arc<AtomicU64>,
    k: Arc<Knobs>,
}

impl ChainLez {
    fn head(&self) -> AttestationHead {
        borsh::from_slice(&self.s.lock().unwrap().root).unwrap()
    }

    fn dry<T>(&self, f: impl FnMut(&mut Attestation) -> T) -> (T, Vec<monero_attestation_types::Claim>) {
        let head = self.head();
        let s = self.s.lock().unwrap();
        let (out, _, claims) = dry_run(&head, |k| Ok::<_, ()>(s.records.get(k).cloned()), f).unwrap();
        (out, claims)
    }

    fn balance(&self, a: &AccountId) -> u128 {
        self.s.lock().unwrap().balances.get(a).copied().unwrap_or_default()
    }

    fn log(&self) -> Vec<String> {
        self.s.lock().unwrap().log.iter().map(|l| l.0.clone()).collect()
    }

    fn sent(&self, name: &str) -> usize {
        self.s.lock().unwrap().log.iter().filter(|l| l.0 == name).count()
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn advance(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    /// Run `m` as the program does, with these accounts declared.
    fn run(&self, declared: &[(AccountId, AccountId, bool)], m: AttestationMessage) -> Result<()> {
        assert_eq!(declared[0], (state_account(&ATT), ATT, false), "the root first");
        let signed = |a: &AccountId| declared.contains(&(*a, ATT, true));
        let name = format!("{m:?}").split([' ', '{']).next().unwrap().to_string();
        let claims = m.claims().ok_or("no claims")?.to_vec();
        let mut s = self.s.lock().unwrap();
        for c in &claims {
            if !declared.contains(&(record_account(&ATT, &c.key), ATT, false)) {
                return Err(format!("{name}: record {:02x?} not declared", c.key));
            }
            if c.value.as_ref() != s.records.get(&c.key) {
                return Err(format!("{name}: claim on {:02x?} is stale", c.key));
            }
        }
        let mut att = Attestation::partial(borsh::from_slice(&s.root).unwrap());
        for c in &claims {
            att.load(&c.key, c.value.as_deref()).map_err(|e| format!("{e:?}"))?;
        }
        att.make_strict();
        let clock = self.now();
        let e = |e| format!("{name}: {e:?}");
        let need =
            |who: &AccountId| if signed(who) { Ok(()) } else { Err(format!("{name}: {who:02x?} does not sign")) };
        let mut deposit = None;
        let mut paid = Settlement::default();
        use AttestationMessage as M;
        let now = match &m {
            M::Stake { now, .. }
            | M::Unstake { now, .. }
            | M::Withdraw { now, .. }
            | M::ClaimCache { now, .. }
            | M::ClaimHeader { now, .. }
            | M::ClaimHeaders { now, .. }
            | M::Challenge { now, .. }
            | M::Bisect { now, .. }
            | M::Choose { now, .. }
            | M::OneStep { now, .. }
            | M::Timeout { now, .. }
            | M::FinalizeAll { now, .. }
            | M::Submit { now, .. }
            | M::Finalize { now, .. } => Some(*now),
            _ => None,
        };
        if now.is_some_and(|n| n > clock) {
            return Err(format!("{name}: dated after the block"));
        }
        match m {
            M::Stake { relayer, now, .. } => {
                need(&relayer)?;
                deposit = Some((relayer, att.stake(&relayer, now).map_err(e)?));
            }
            M::Unstake { relayer, now, .. } => {
                need(&relayer)?;
                att.unstake(&relayer, now).map_err(e)?;
            }
            M::Withdraw { relayer, now, .. } => paid = att.withdraw(&relayer, now).map_err(e)?,
            M::ClaimCache { claimant, now, work, programs, .. } => {
                need(&claimant)?;
                att.claim_cache(&claimant, &work, &programs, &RandomX, now).map_err(e)?;
            }
            M::ClaimHeaders { claimant, now, headers, .. } => {
                need(&claimant)?;
                att.claim_headers(&claimant, &headers, now).map_err(e)?;
            }
            M::Submit { now, header, tx_root, tx_count, .. } => {
                att.submit_header(&header, &tx_root, tx_count, now).map_err(e)?;
            }
            M::Challenge { challenger, now, claim, .. } => {
                need(&challenger)?;
                att.challenge(&challenger, &claim, &RandomX, now).map_err(e)?;
                deposit = Some((challenger, BOND));
            }
            M::Bisect { caller, now, dispute, roots, .. } => {
                need(&caller)?;
                att.bisect(&caller, &dispute, roots, now).map_err(e)?;
            }
            M::Choose { caller, now, dispute, index, .. } => {
                need(&caller)?;
                att.choose(&caller, &dispute, index, now).map_err(e)?;
            }
            M::OneStep { caller, now, dispute, witness, .. } => {
                need(&caller)?;
                paid = att.one_step(&caller, &dispute, &witness, &RandomX, now).map_err(e)?;
            }
            M::Timeout { now, dispute, .. } => paid = att.timeout(&dispute, now).map_err(e)?,
            M::CloseDispute { dispute, .. } => paid = att.close_dispute(&dispute).map_err(e)?,
            M::Finalize { now, claim, .. } => {
                att.finalize(&claim, now).map_err(e)?;
            }
            M::FinalizeAll { now, ids, .. } => {
                att.finalize_all(&ids, now).map_err(e)?;
            }
            M::DropClaim { claim, .. } => att.drop_claim(&claim).map_err(e)?,
            m => return Err(format!("not a message this test runs: {m:?}")),
        }
        let vault = state_account(&ATT);
        if let Some((who, amount)) = deposit {
            if !declared.contains(&(who, NATIVE, true)) || !declared.contains(&(vault, NATIVE, false)) {
                return Err(format!("{name}: the deposit's balances not declared"));
            }
            let b = s.balances.entry(who).or_default();
            *b = b.checked_sub(amount).ok_or(format!("{name}: not enough to deposit"))?;
            *s.balances.entry(vault).or_default() += amount;
        }
        for p in paid.payouts.iter().filter(|p| p.amount > 0) {
            if !declared.iter().any(|d| (d.0, d.1) == (p.to, NATIVE)) || !declared.contains(&(vault, NATIVE, false)) {
                return Err(format!("{name}: payee {:02x?} not declared", p.to));
            }
            *s.balances.get_mut(&vault).unwrap() -= p.amount;
            *s.balances.entry(p.to).or_default() += p.amount;
        }
        if paid.burnt > 0 {
            let sink = burn_account(&ATT);
            if !declared.contains(&(sink, ATT, false)) || !declared.contains(&(sink, NATIVE, false)) {
                return Err(format!("{name}: the burn sink not declared"));
            }
            *s.balances.get_mut(&vault).unwrap() -= paid.burnt;
            *s.balances.entry(sink).or_default() += paid.burnt;
        }
        let mut changes = Vec::new();
        att.changes(&mut changes);
        for (key, _, write) in applies(&claims, changes).map_err(|k| format!("{name}: unclaimed {k:02x?}"))? {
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
        s.log.push((name, Instant::now()));
        Ok(())
    }

    /// A party's message by hand: `signer` signing (and paying `deposit`),
    /// `paid`'s payees and burn sink declared.
    fn by_hand(&self, signer: Option<AccountId>, deposit: bool, paid: Option<&Settlement>, m: AttestationMessage) {
        let mut d = vec![(state_account(&ATT), ATT, false)];
        d.extend(m.declared_records().iter().map(|k| (record_account(&ATT, k), ATT, false)));
        if let Some(s) = signer {
            d.push((s, ATT, true));
            if deposit {
                d.push((s, NATIVE, true));
            }
        }
        d.push((state_account(&ATT), NATIVE, false));
        for p in paid.map(|p| p.payouts.clone()).unwrap_or_default() {
            d.push((p.to, NATIVE, false));
        }
        if paid.is_some_and(|p| p.burnt > 0) {
            d.push((burn_account(&ATT), ATT, false));
            d.push((burn_account(&ATT), NATIVE, false));
        }
        self.run(&d, m).unwrap();
    }
}

impl Lez for ChainLez {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        assert_eq!(root, 0);
        // A sequencer's block: the send waits for it, holding nothing.
        thread::sleep(Duration::from_millis(self.k.send_ms.load(Ordering::SeqCst)));
        if self.k.closed.load(Ordering::SeqCst) {
            return Err("lez_core: not sent: no wallet is open".into());
        }
        if let Some(e) = self.k.fail.lock().unwrap().clone() {
            return Err(e);
        }
        if self.k.refuse_finalize.load(Ordering::SeqCst)
            && matches!(borsh::from_slice(&message), Ok(AttestationMessage::FinalizeAll { .. }))
        {
            return Err("lez_core: not sent: send_generic_public_transaction: wallet FFI error 26".into());
        }
        let h = |s: &String| monero_attestation_module::hash(s).unwrap();
        let declared: Vec<(AccountId, AccountId, bool)> =
            accounts.iter().zip(&actor_programs).zip(signers).map(|((a, p), s)| (h(a), h(p), s)).collect();
        self.run(&declared, borsh::from_slice(&message).map_err(|e| e.to_string())?)?;
        Ok(json!({ "success": true }))
    }

    fn account(&self, id: &str) -> Result<Value> {
        self.k.reads.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(self.k.read_ms.load(Ordering::SeqCst)));
        if self.k.closed.load(Ordering::SeqCst) {
            return Ok(Value::Null);
        }
        let s = self.s.lock().unwrap();
        let data = if id == hex::encode(state_account(&ATT)) {
            Some(s.root.clone()).filter(|r| !r.is_empty())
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

    fn wallet_open(&self) -> Result<Option<bool>> {
        Ok(Some(!self.k.closed.load(Ordering::SeqCst)))
    }

    fn now_ms(&self) -> Result<u64> {
        Ok(self.now())
    }
}

/// The devnet chain's main chain as the node, the checkpoint's seeds below.
#[derive(Clone)]
struct DevNode {
    relay: Arc<Mutex<Relay>>,
    seeds: Vec<(u64, Hash)>,
    k: Arc<Knobs>,
}

impl DevNode {
    fn up(&self) -> Result<()> {
        if self.k.node_down.load(Ordering::SeqCst) {
            return Err("monero_node_module: no answer within 30 s (get_block_count)".into());
        }
        Ok(())
    }
}

impl Node for DevNode {
    fn json_rpc(&self, method: &str, _: Value) -> Result<Value> {
        Err(format!("devnet: no {method}"))
    }

    fn endpoint(&self, path: &str, _: Value) -> Result<Value> {
        Err(format!("devnet: no {path}"))
    }

    fn count(&self) -> Result<u64> {
        self.up()?;
        Ok(self.relay.lock().unwrap().chain.tip().height + 1)
    }

    fn block(&self, height: u64) -> Result<Block> {
        self.up()?;
        let r = self.relay.lock().unwrap();
        let hash = *r.chain.main_hash(height).ok_or("no such block")?;
        let (header, leaves) = r.block(&hash).ok_or("a checkpoint block")?;
        Ok(Block { height, hash, header: header.to_vec(), tx_hashes: leaves.to_vec() })
    }

    fn hash_at(&self, height: u64) -> Result<Hash> {
        self.up()?;
        if let Some(h) = self.relay.lock().unwrap().chain.main_hash(height) {
            return Ok(*h);
        }
        self.seeds.iter().find(|s| s.0 == height).map(|s| s.1).ok_or(format!("no block {height}"))
    }
}

/// An attestation at the devnet's checkpoint, `ahead` blocks behind its node.
struct World {
    lez: ChainLez,
    node: DevNode,
    relay: Arc<Mutex<Relay>>,
    tip: u64,
    k: Arc<Knobs>,
}

fn world(pow: PowMode, ahead: u64) -> World {
    let mut cp: Checkpoint = devnet::checkpoint();
    // Difficulty 1 a block: any RandomX hash meets it.
    for (i, e) in cp.entries.iter_mut().enumerate() {
        e.cumulative_difficulty = i as u128 + 1;
    }
    let tip = *cp.entries.last().unwrap();
    let start = tip.timestamp * 1000 + 1000;
    let att = cp.start(pow, start).unwrap();
    let k = Arc::new(Knobs::default());
    let store = Store {
        root: borsh::to_vec(&att.head()).unwrap(),
        records: att.records().into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
        balances: [R, X].iter().map(|a| (*a, 10 * STAKE)).collect(),
        log: Vec::new(),
    };
    let lez = ChainLez { s: Arc::new(Mutex::new(store)), clock: Arc::new(AtomicU64::new(start)), k: k.clone() };
    let relay = Arc::new(Mutex::new(Relay::at(&cp)));
    let node = DevNode {
        relay: relay.clone(),
        seeds: cp.seeds.iter().copied().chain(cp.entries.iter().map(|e| (e.height, e.hash))).collect(),
        k: k.clone(),
    };
    let w = World { lez, node, relay, tip: tip.height, k };
    w.mine(ahead);
    w
}

impl World {
    /// `n` more blocks on the node, and the time they took.
    fn mine(&self, n: u64) {
        for _ in 0..n {
            self.relay.lock().unwrap().next(&[]);
        }
        self.lez.advance(n * devnet::BLOCK_TIME * 1000);
    }

    fn top(&self) -> u64 {
        self.node.count().unwrap() - 1
    }

    fn chain(&self, config: &Config) -> MoneroAttestation<DevNode, ChainLez> {
        MoneroAttestation { node: self.node.clone(), lez: self.lez.clone(), config: config.clone() }
    }
}

fn config(batch: u64, f: impl FnOnce(&mut Config)) -> Config {
    let mut c = Config {
        network: "mainnet".into(),
        account: hex::encode(R),
        attestation: hex::encode(ATT),
        auto_relay: true,
        batch,
        ..Config::default()
    };
    f(&mut c);
    c
}

// ---------------------------------------------------------------------------
// The module around the pass: what the glue holds.

struct Rig {
    w: World,
    config: Arc<Mutex<Config>>,
    jobs: Arc<PushJobs>,
    auto: Arc<AutoRelay>,
    duties: Arc<Mutex<Duties>>,
    seen: Arc<Mutex<DutyState>>,
    policy: PushPolicy,
    threads: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
    /// The attestation's program check, as the glue passes it.
    refused: Mutex<Option<Refusal>>,
}

fn quick() -> AutoPolicy {
    AutoPolicy {
        backoff: Duration::from_millis(300),
        backoff_cap: Duration::from_millis(1200),
        finalize_every: Duration::from_millis(0),
    }
}

impl Rig {
    fn new(w: World, config: Config) -> Self {
        Self::with(w, config, quick())
    }

    fn with(w: World, config: Config, policy: AutoPolicy) -> Self {
        Rig {
            w,
            config: Arc::new(Mutex::new(config)),
            jobs: Arc::default(),
            auto: Arc::new(AutoRelay::new(policy)),
            duties: Arc::default(),
            seen: Arc::default(),
            policy: PushPolicy { attempts: 3, backoff: Duration::from_millis(50), lock_wait: Duration::from_secs(30) },
            threads: Arc::default(),
            refused: Mutex::new(None),
        }
    }

    fn cfg(&self) -> Config {
        self.config.lock().unwrap().clone()
    }

    fn set(&self, f: impl FnOnce(&mut Config)) {
        f(&mut self.config.lock().unwrap());
    }

    fn chain(&self) -> MoneroAttestation<DevNode, ChainLez> {
        self.w.chain(&self.cfg())
    }

    /// One pass of the worker, as `tick_once` runs it.
    fn pass(&self) -> monero_attestation_module::duties::TickOut {
        let config = self.cfg();
        let chain = self.w.chain(&config);
        let mut d = lock_for(&self.duties, Duration::from_secs(30)).unwrap();
        let refused = self.refused.lock().unwrap().clone();
        let out = run_pass(&chain, &mut d, &self.auto, &self.jobs, refused.as_ref(), &mut |job, to| {
            let (jobs, duties, seen, auto, shared, policy) = (
                self.jobs.clone(),
                self.duties.clone(),
                self.seen.clone(),
                self.auto.clone(),
                self.config.clone(),
                self.policy.clone(),
            );
            let chain = self.w.chain(&config);
            let handle = thread::spawn(move || {
                let wanted = || shared.lock().unwrap().auto_relay;
                run_catch_up(&jobs, job, &chain, &duties, &seen, to, &auto, &wanted, &policy);
            });
            self.threads.lock().unwrap().push(handle);
        });
        *self.seen.lock().unwrap() = d.state.clone();
        out
    }

    /// `push_status`, as the glue gives it (without the duties' own fields).
    fn status(&self) -> Value {
        let mut v = self.jobs.status();
        v["autoRelay"] = self.auto.status(self.cfg().auto_relay, &self.jobs);
        v
    }

    /// Wait until no push runs, and let its thread end.
    fn settle(&self) {
        let deadline = Instant::now() + Duration::from_secs(120);
        while self.jobs.running() {
            assert!(Instant::now() < deadline, "the push never ended: {}", self.status());
            thread::sleep(Duration::from_millis(10));
        }
        let threads: Vec<_> = self.threads.lock().unwrap().drain(..).collect();
        for t in threads {
            t.join().unwrap();
        }
    }

    fn until(&self, what: &str, mut f: impl FnMut(&Rig) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !f(self) {
            assert!(Instant::now() < deadline, "never: {what}: {}", self.status());
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The heights of the account's claims the duties hold.
    fn claimed(&self) -> Vec<u64> {
        let mut c: Vec<u64> =
            self.duties.lock().unwrap().state.own.iter().filter_map(|c| c.block.map(|b| b.0)).collect();
        c.sort();
        c
    }
}

fn staked(w: &World, config: &Config) {
    w.chain(config).stake().unwrap();
}

fn auto_relay(s: &Value) -> (String, Option<String>) {
    let a = &s["autoRelay"];
    (a["state"].as_str().unwrap().to_owned(), a["why"].as_str().map(str::to_owned))
}

// ---------------------------------------------------------------------------

#[test]
fn an_unstaked_account_waits_with_its_reason_and_starts_by_itself_once_staked() {
    let w = world(PowMode::FraudProof(params()), 20);
    let rig = Rig::new(w, config(4, |_| {}));
    // Before any pass: starting.
    assert_eq!(auto_relay(&rig.status()), ("starting".into(), None));

    for _ in 0..3 {
        let out = rig.pass();
        let Relayed::Waiting(Wait { why, reason }) = &out.relayed else { panic!("{:?}", out.relayed) };
        assert_eq!(*why, WaitWhy::NotStaked);
        assert!(reason.contains("not staked"), "{reason}");
    }
    let s = rig.status();
    assert_eq!(auto_relay(&s), ("waiting".into(), Some("not_staked".into())), "{s}");
    assert!(s["autoRelay"]["reason"].as_str().unwrap().contains("stake"), "{s}");
    assert_eq!((s["running"].clone(), s["job"].clone(), s["auto"].clone()), (json!(false), json!(0), json!(false)));
    assert_eq!(rig.w.lez.sent("ClaimHeaders"), 0, "nothing sent while it waits");

    // The person stakes: the next pass goes on by itself, as a catch-up.
    staked(&rig.w, &rig.cfg());
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { behind: 20, .. }), "{:?}", out.relayed);
    let s = rig.status();
    assert_eq!(s["auto"], true, "{s}");
    assert_eq!(s["autoRelay"]["state"], "catching_up", "{s}");
    rig.settle();
    let s = rig.status();
    assert_eq!(
        (s["state"].clone(), s["auto"].clone(), s["sent"].clone(), s["total"].clone()),
        ("done".into(), true.into(), 20.into(), 20.into()),
        "{s}"
    );
    assert_eq!(auto_relay(&s), ("level".into(), None), "{s}");
    assert_eq!(rig.claimed().len(), 20);
}

#[test]
fn a_catch_up_sends_several_batches_in_one_pass_s_time_and_ends_level() {
    let w = world(PowMode::FraudProof(params()), 24);
    w.k.send_ms.store(100, Ordering::SeqCst);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());

    // The pass itself claims nothing: it starts the job and returns.
    let began = Instant::now();
    let out = rig.pass();
    let pass_took = began.elapsed();
    assert!(matches!(out.relayed, Relayed::CatchUp { behind: 24, .. }), "{:?}", out.relayed);
    let s = rig.status();
    assert_eq!((s["auto"].clone(), s["running"].clone()), (json!(true), json!(true)), "{s}");
    assert_eq!(s["autoRelay"]["state"], "catching_up");
    assert!(pass_took < Duration::from_secs(5), "{pass_took:?}");

    // Meanwhile the status reads from memory: total, sent, remaining.
    let mut seen_partial = false;
    rig.until("the job ends", |r| {
        let s = r.status();
        if s["running"] == true && s["sent"].as_u64().unwrap() > 0 && s["sent"].as_u64().unwrap() < 24 {
            seen_partial = true;
            assert_eq!(s["total"], 24);
            assert_eq!(s["remaining"].as_u64().unwrap() + s["sent"].as_u64().unwrap(), 24);
            assert_eq!(s["autoRelay"]["behind"], s["remaining"], "{s}");
        }
        !r.jobs.running()
    });
    rig.settle();
    assert!(seen_partial, "the status counted up while the job sent");
    // Six batches of four, from one pass, one job.
    assert_eq!(rig.w.lez.sent("ClaimHeaders"), 6, "{:?}", rig.w.lez.log());
    assert_eq!(rig.jobs.status()["job"], 1);
    assert_eq!(rig.claimed().len(), 24);
    assert_eq!(rig.claimed().last().copied(), Some(rig.w.top()));
    let s = rig.status();
    assert_eq!(
        (s["state"].clone(), s["transactions"].clone(), s["failed"].clone()),
        ("done".into(), 6.into(), 0.into()),
        "{s}"
    );
    assert_eq!(s["heightsDone"], json!({ "from": rig.w.tip + 1, "to": rig.w.top() + 1 }));

    // Level: the next pass has nothing to claim; one more block, one batch.
    let out = rig.pass();
    assert_eq!(out.relayed, Relayed::Level, "{:?}", out.errors);
    assert_eq!(auto_relay(&rig.status()), ("level".into(), None));
    rig.w.mine(1);
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::Batch { behind: 1, .. }), "{:?}", out.relayed);
    assert_eq!(rig.jobs.status()["job"], 1, "no second job for one block");
    assert_eq!(auto_relay(&rig.status()), ("level".into(), None));
    assert_eq!(rig.claimed().last().copied(), Some(rig.w.top()));
}

#[test]
fn within_a_batch_behind_a_pass_claims_one_batch_and_starts_no_job() {
    let w = world(PowMode::FraudProof(params()), 3);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::Batch { from, to, behind: 3 } if to - from == 3), "{:?}", out.relayed);
    assert_eq!(rig.jobs.status()["job"], 0);
    assert_eq!(rig.w.lez.sent("ClaimHeaders"), 1);
    assert_eq!(auto_relay(&rig.status()), ("level".into(), None));
}

#[test]
fn a_pass_neither_claims_nor_finalizes_while_a_person_waits() {
    let w = world(PowMode::FraudProof(params()), 3);
    let rig = Rig::new(w, config(8, |_| {}));
    staked(&rig.w, &rig.cfg());
    rig.pass();
    assert_eq!(rig.claimed().len(), 3);
    rig.w.lez.advance(WINDOW + 1);

    rig.jobs.step_aside(Duration::from_secs(20));
    let out = rig.pass();
    assert_eq!(out.relayed, Relayed::Idle);
    assert_eq!((rig.w.lez.sent("FinalizeAll"), rig.claimed().len()), (0, 3));
    // What it was doing is still what it says.
    assert_eq!(auto_relay(&rig.status()), ("level".into(), None));

    rig.jobs.step_aside(Duration::ZERO);
    rig.pass();
    assert_eq!((rig.w.lez.sent("FinalizeAll"), rig.claimed().len()), (1, 0));
}

#[test]
fn switching_auto_relay_off_mid_catch_up_stops_it_after_the_transaction_in_flight() {
    let w = world(PowMode::FraudProof(params()), 40);
    w.k.send_ms.store(400, Ordering::SeqCst);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    rig.pass();
    rig.until("two batches sent", |r| r.w.lez.sent("ClaimHeaders") >= 2);

    // Off: the status says it stops; the job ends after its transaction in
    // flight (one more batch at most), cancelled, not failed.
    let sent_then = rig.w.lez.sent("ClaimHeaders");
    rig.set(|c| c.auto_relay = false);
    rig.auto.reset();
    let s = rig.status();
    assert_eq!(auto_relay(&s), ("off".into(), Some("stopping".into())), "{s}");
    rig.settle();
    let s = rig.status();
    assert_eq!((s["state"].clone(), s["failed"].clone()), ("cancelled".into(), 0.into()), "{s}");
    assert!(s["sent"].as_u64().unwrap() < 40, "{s}");
    assert!(rig.w.lez.sent("ClaimHeaders") <= sent_then + 1, "{} then {}", rig.w.lez.sent("ClaimHeaders"), sent_then);
    assert_eq!(auto_relay(&s), ("off".into(), None), "{s}");
    assert!(!rig.auto.held(), "off is not a cancel by hand: nothing is held");

    // Off, passes send nothing more of headers.
    let sent = rig.w.lez.sent("ClaimHeaders");
    let out = rig.pass();
    assert_eq!(out.relayed, Relayed::Idle);
    assert_eq!(rig.w.lez.sent("ClaimHeaders"), sent);

    // On again: it goes on from what was claimed, by itself.
    rig.set(|c| c.auto_relay = true);
    rig.auto.reset();
    rig.w.k.send_ms.store(0, Ordering::SeqCst);
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { .. }), "{:?}", out.relayed);
    rig.settle();
    assert_eq!(rig.claimed().len(), 40, "{:?}", rig.claimed());
    assert_eq!(rig.jobs.status()["job"], 2);
}

#[test]
fn a_push_by_hand_and_a_catch_up_do_not_run_together() {
    let w = world(PowMode::FraudProof(params()), 24);
    w.k.send_ms.store(250, Ordering::SeqCst);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    rig.pass();
    rig.until("a batch sent", |r| r.w.lez.sent("ClaimHeaders") >= 1);

    // A push by hand while the catch-up runs: refused, with the running
    // push's status, which says it is automatic.
    let Err(status) = rig.jobs.start() else { panic!("a second push started") };
    assert_eq!((status["auto"].clone(), status["running"].clone()), (json!(true), json!(true)));
    assert_eq!(rig.jobs.kind(), PushKind::Auto);
    // And a pass during it starts nothing: the push is the sender.
    let out = rig.pass();
    assert_eq!(out.relayed, Relayed::Idle);
    assert_eq!(rig.jobs.status()["job"], 1);

    // push_cancel stops it after the transaction in flight; autoRelay then
    // claims one batch a pass, and says why, until it is switched off and on.
    assert!(rig.jobs.cancel());
    rig.settle();
    let s = rig.status();
    assert_eq!(s["state"], "cancelled", "{s}");
    assert!(rig.auto.held());
    rig.w.k.send_ms.store(0, Ordering::SeqCst);
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::Batch { .. }), "a batch, not a job: {:?}", out.relayed);
    let s = rig.status();
    assert_eq!(auto_relay(&s), ("relaying".into(), Some("catch_up_cancelled".into())), "{s}");
    assert!(s["autoRelay"]["behind"].as_u64().unwrap() > 0, "{s}");
    assert_eq!(rig.jobs.status()["job"], 1);
    rig.auto.reset();
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { .. }), "{:?}", out.relayed);
    rig.settle();
    assert_eq!(rig.claimed().last().copied(), Some(rig.w.top()));
}

#[test]
fn a_push_by_hand_running_when_auto_relay_is_switched_on_is_waited_for() {
    let w = world(PowMode::FraudProof(params()), 12);
    w.k.send_ms.store(150, Ordering::SeqCst);
    let rig = Rig::new(w, config(4, |c| c.auto_relay = false));
    staked(&rig.w, &rig.cfg());
    // A push by hand, as push_headers starts it (autoRelay off).
    let job = rig.jobs.start().unwrap();
    {
        let (jobs, duties, seen, chain) = (rig.jobs.clone(), rig.duties.clone(), rig.seen.clone(), rig.chain());
        let to = rig.w.top();
        let h =
            thread::spawn(move || monero_attestation_module::jobs::run_push(&jobs, job, &chain, &duties, &seen, to));
        rig.threads.lock().unwrap().push(h);
    }
    rig.until("a batch sent", |r| r.w.lez.sent("ClaimHeaders") >= 1);
    rig.set(|c| c.auto_relay = true);
    rig.auto.reset();
    let s = rig.status();
    assert_eq!(auto_relay(&s), ("waiting".into(), Some("manual_push".into())), "{s}");
    assert_eq!(s["auto"], false);
    let out = rig.pass();
    assert_eq!(out.relayed, Relayed::Idle, "the push is the sender");
    assert_eq!(rig.jobs.status()["job"], 1, "no catch-up beside it");
    rig.settle();
    let s = rig.status();
    assert_eq!((s["state"].clone(), s["auto"].clone()), ("done".into(), false.into()), "{s}");
    // It has ended: autoRelay is level (or one batch away) from the tip.
    let out = rig.pass();
    assert_eq!(out.relayed, Relayed::Level, "{out:?}");
}

#[test]
fn a_catch_up_finalizes_between_its_transactions_and_the_pass_still_defends() {
    // autoDefend on. The first claims' windows run during the catch-up, and
    // the job finalizes them (the pass, which would collide with its claims on
    // the stake record, does not). A wrongful challenge of one of the job's
    // claims is answered by the pass while the job runs.
    let w = world(PowMode::FraudProof(params()), 24);
    let cfg = config(2, |c| c.auto_defend = true);
    let rig = Rig::new(w, cfg.clone());
    staked(&rig.w, &cfg);
    rig.w.k.send_ms.store(300, Ordering::SeqCst);
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { .. }), "{:?}", out.relayed);
    assert_eq!(rig.w.lez.sent("FinalizeAll"), 0, "nothing finalized yet");
    rig.until("two batches of the job", |r| r.w.lez.sent("ClaimHeaders") >= 2);
    let before = rig.claimed();
    assert!(!before.is_empty());
    // The windows of these claims run while the job goes on: the job
    // finalizes them between its transactions (not the pass, whose
    // FinalizeAll would make the job's next claim stale), and the duties it
    // merges into forget them.
    rig.w.lez.advance(WINDOW + 1000);
    rig.until("FinalizeAll", |r| r.w.lez.sent("FinalizeAll") >= 1);
    assert!(rig.jobs.running(), "finalized while it ran: {}", rig.status());
    rig.until("the old claims forgotten", |r| {
        let own: Vec<u64> = r.claimed();
        before.iter().all(|h| !own.contains(h))
    });
    assert_eq!(rig.jobs.status()["failed"], 0, "{}", rig.status());
    rig.until("a claim after them", |r| !r.claimed().is_empty());

    // X challenges the newest claim of the job, wrongfully.
    let id: ClaimId = {
        let d = rig.duties.lock().unwrap();
        d.state.own.iter().filter(|c| c.block.is_some()).max_by_key(|c| c.block.unwrap().0).unwrap().id
    };
    let now = rig.w.lez.now();
    let (out, claims) = rig.w.lez.dry(|a| a.challenge(&X, &id, &RandomX, now));
    let dispute: DisputeId = out.unwrap();
    rig.w.lez.by_hand(Some(X), true, None, AttestationMessage::Challenge { challenger: X, now, claim: id, claims });

    let mut moved_during = false;
    let mut rounds = 0;
    loop {
        rounds += 1;
        assert!(rounds < 400, "the dispute does not end");
        rig.w.lez.advance(1000);
        let now = rig.w.lez.now();
        // The wrongful challenger steers to step 1000.
        let (d, _) = rig.w.lez.dry(|a| a.fraud().dispute(&dispute).cloned());
        if let Some(d) = d.filter(|d| d.turn == Party::Challenger) {
            let parts = d.parts(SPLIT);
            let points = d.points(parts);
            let t = 1000u64.clamp(d.lo, d.hi - 1);
            let index = (0..parts).find(|&j| points[j as usize] <= t && t < points[j as usize + 1]).unwrap();
            let (out, claims) = rig.w.lez.dry(|a| a.choose(&X, &dispute, index, now));
            out.unwrap();
            let m = AttestationMessage::Choose { caller: X, now, dispute, index, claims };
            rig.w.lez.by_hand(Some(X), false, None, m);
        }
        let defended = |r: &Rig| r.w.lez.sent("Bisect") + r.w.lez.sent("OneStep");
        let before_moves = defended(&rig);
        let running = rig.jobs.running();
        let out = rig.pass();
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        if defended(&rig) > before_moves && running && rig.jobs.running() {
            moved_during = true;
        }
        let open = rig.w.lez.dry(|a| a.fraud().dispute(&dispute).is_some()).0;
        if !open {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(moved_during, "a defence move was sent while the catch-up ran: {:?}", rig.w.lez.log());
    rig.settle();
    let d = rig.duties.lock().unwrap();
    let e = d.state.disputes.iter().find(|e| e.challenger == X).expect("the dispute is the duties'");
    assert_eq!(e.outcome, Outcome::Won, "{e:?}");
    drop(d);
    assert_eq!(rig.w.lez.balance(&X), 10 * STAKE - BOND);
    // The catch-up carried on to the node's tip.
    assert_eq!(rig.claimed().last().copied(), Some(rig.w.top()));
}

#[test]
fn a_failing_catch_up_holds_off_with_a_doubling_pause_and_says_why() {
    let w = world(PowMode::FraudProof(params()), 12);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    *rig.w.k.fail.lock().unwrap() = Some("lez_core: not sent: the sequencer refused".into());

    // First failure: a job, failed at its first transaction.
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { .. }));
    rig.settle();
    let s = rig.status();
    assert_eq!(s["state"], "failed", "{s}");
    assert_eq!(auto_relay(&s), ("retrying".into(), None), "{s}");
    assert!(s["autoRelay"]["error"].as_str().unwrap().contains("sequencer refused"), "{s}");
    assert_eq!(s["autoRelay"]["failures"], 1);
    let next = s["autoRelay"]["nextInMs"].as_u64().unwrap();
    assert!(next > 0 && next <= 300, "{s}");

    // A pass in the hold-off starts nothing, however often it runs: no spin.
    let jobs_before = rig.jobs.status()["job"].as_u64().unwrap();
    for _ in 0..20 {
        let out = rig.pass();
        assert_eq!(out.relayed, Relayed::Idle);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(rig.jobs.status()["job"].as_u64().unwrap(), jobs_before, "no job in the hold-off");

    // After it, the pass tries again, and fails again: twice the pause.
    thread::sleep(Duration::from_millis(350));
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { .. }), "{:?}", out.relayed);
    rig.settle();
    let s = rig.status();
    assert_eq!(s["autoRelay"]["failures"], 2, "{s}");
    let next = s["autoRelay"]["nextInMs"].as_u64().unwrap();
    assert!(next > 300 && next <= 600, "doubled: {s}");
    assert_eq!(rig.jobs.status()["job"].as_u64().unwrap(), jobs_before + 1);

    // The sequencer is back: after the pause the next job runs to its end,
    // and the hold-off and the failures are gone.
    *rig.w.k.fail.lock().unwrap() = None;
    thread::sleep(Duration::from_millis(650));
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { .. }), "{:?}", out.relayed);
    rig.settle();
    let s = rig.status();
    assert_eq!(auto_relay(&s), ("level".into(), None), "{s}");
    assert_eq!((s["autoRelay"]["failures"].clone(), s["autoRelay"]["nextInMs"].clone()), (json!(0), Value::Null));
    assert_eq!(rig.claimed().last().copied(), Some(rig.w.top()));
}

#[test]
fn a_failure_after_progress_counts_as_the_first() {
    let a = AutoRelay::new(quick());
    a.job_ended(monero_attestation_module::relaying::JobEnd::Failed { error: "a".into(), progressed: false });
    a.job_ended(monero_attestation_module::relaying::JobEnd::Failed { error: "b".into(), progressed: false });
    assert!(a.holdoff().unwrap() > Duration::from_millis(300));
    a.job_ended(monero_attestation_module::relaying::JobEnd::Failed { error: "c".into(), progressed: true });
    assert!(a.holdoff().unwrap() <= Duration::from_millis(300));
    // The longest pause is the cap.
    for _ in 0..30 {
        a.job_ended(monero_attestation_module::relaying::JobEnd::Failed { error: "d".into(), progressed: false });
    }
    assert!(a.holdoff().unwrap() <= Duration::from_millis(1200));
}

#[test]
fn the_state_says_why_it_waits() {
    // The wallet is closed: LEZ answers nothing, and says so when asked.
    let w = world(PowMode::FraudProof(params()), 10);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    rig.w.k.closed.store(true, Ordering::SeqCst);
    let out = rig.pass();
    let Relayed::Waiting(w) = &out.relayed else { panic!("{:?}", out.relayed) };
    assert_eq!(w.why, WaitWhy::WalletClosed, "{w:?}");
    let s = rig.status();
    assert_eq!(auto_relay(&s), ("waiting".into(), Some("wallet_closed".into())), "{s}");
    // Open again: a pass goes on by itself.
    rig.w.k.closed.store(false, Ordering::SeqCst);
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { .. }), "{:?}", out.relayed);
    rig.settle();

    // The wallet is open, the attestation is not there (not initialized).
    let w = world(PowMode::FraudProof(params()), 10);
    w.lez.s.lock().unwrap().root.clear();
    let rig = Rig::new(w, config(4, |_| {}));
    let out = rig.pass();
    let Relayed::Waiting(w) = &out.relayed else { panic!("{:?}", out.relayed) };
    assert_eq!(w.why, WaitWhy::AttestationUnreadable, "{w:?}");
    assert!(w.reason.contains("not initialized"), "{w:?}");
    assert_eq!(auto_relay(&rig.status()), ("waiting".into(), Some("attestation_unreadable".into())));

    // The program check refuses the attestation: nothing is tried.
    let w = world(PowMode::FraudProof(params()), 10);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    *rig.refused.lock().unwrap() =
        Some(Refusal { code: "wrong_image_id".into(), reason: "the program is not the reviewed build".into() });
    let reads = rig.w.k.reads.load(Ordering::SeqCst);
    let out = rig.pass();
    assert_eq!(out.relayed, Relayed::Idle);
    let s = rig.status();
    assert_eq!(auto_relay(&s), ("waiting".into(), Some("program_refused".into())), "{s}");
    assert!(s["autoRelay"]["reason"].as_str().unwrap().contains("reviewed build"));
    assert_eq!(rig.w.lez.sent("ClaimHeaders") + rig.w.lez.sent("ClaimCache"), 0);
    let _ = reads;
    // Not read yet by the check, and the wallet closed: the wallet is the reason.
    rig.w.k.closed.store(true, Ordering::SeqCst);
    *rig.refused.lock().unwrap() = Some(Refusal { code: "unreadable".into(), reason: "cannot read the header".into() });
    rig.pass();
    assert_eq!(auto_relay(&rig.status()), ("waiting".into(), Some("wallet_closed".into())));
    rig.w.k.closed.store(false, Ordering::SeqCst);
    rig.pass();
    assert_eq!(auto_relay(&rig.status()), ("waiting".into(), Some("attestation_unreadable".into())));
    *rig.refused.lock().unwrap() = None;

    // A stake that takes no new claims.
    let cfg = rig.cfg();
    rig.w.chain(&cfg).unstake().unwrap();
    rig.pass();
    let s = rig.status();
    assert_eq!(auto_relay(&s), ("waiting".into(), Some("stake_not_active".into())), "{s}");
    assert!(StakeStatus::Active != StakeStatus::Slashed);

    // The node does not answer.
    let w = world(PowMode::FraudProof(params()), 10);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    rig.w.k.node_down.store(true, Ordering::SeqCst);
    rig.pass();
    assert_eq!(auto_relay(&rig.status()), ("waiting".into(), Some("node_unreachable".into())));

    // No account.
    let w = world(PowMode::FraudProof(params()), 10);
    let rig = Rig::new(w, config(4, |c| c.account.clear()));
    rig.pass();
    assert_eq!(auto_relay(&rig.status()), ("waiting".into(), Some("no_account".into())));

    // Off: off, whatever was found.
    rig.set(|c| c.auto_relay = false);
    let s = rig.status();
    assert_eq!((s["autoRelay"]["state"].clone(), s["autoRelay"]["enabled"].clone()), (json!("off"), json!(false)));
}

#[test]
fn a_new_catch_up_job_is_recorded_as_automatic_and_the_old_status_fields_stay() {
    let w = world(PowMode::FraudProof(params()), 9);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    let idle = rig.status();
    for field in [
        "job",
        "state",
        "running",
        "cancelling",
        "total",
        "sent",
        "remaining",
        "transactions",
        "failed",
        "lastError",
        "retry",
        "retries",
        "startedAt",
        "finishedAt",
        "elapsedMs",
        "rate",
        "recentRate",
        "etaMs",
        "heightsDone",
    ] {
        assert!(idle.get(field).is_some(), "{field} is still in push_status: {idle}");
    }
    assert_eq!(idle["auto"], false);
    rig.pass();
    rig.settle();
    let s = rig.status();
    assert_eq!(s["auto"], true);
    for key in ["enabled", "state", "why", "reason", "error", "behind", "failures", "nextInMs", "held", "at"] {
        assert!(s["autoRelay"].get(key).is_some(), "autoRelay.{key}: {s}");
    }
}

#[test]
fn an_unchecked_attestation_catches_up_the_same_way() {
    let w = world(PowMode::Unchecked, 30);
    let rig = Rig::new(w, config(0, |_| {}));
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { behind: 30, .. }), "{:?}", out.relayed);
    rig.settle();
    let s = rig.status();
    assert_eq!(
        (s["state"].clone(), s["sent"].clone(), s["auto"].clone()),
        ("done".into(), 30.into(), true.into()),
        "{s}"
    );
    assert_eq!(rig.w.lez.head().chain.tip.height, rig.w.top());
    assert_eq!(rig.pass().relayed, Relayed::Level);
}

#[test]
fn push_status_does_not_wait_for_lez_the_node_or_the_duties() {
    let w = world(PowMode::FraudProof(params()), 12);
    let rig = Rig::new(w, config(4, |_| {}));
    staked(&rig.w, &rig.cfg());
    rig.pass();
    rig.until("the job sends", |r| r.w.lez.sent("ClaimHeaders") >= 1);
    // From now on every read takes 5 s, the node does not answer, the duties
    // are held by a pass that never ends, and the config is being replaced.
    rig.w.k.read_ms.store(5000, Ordering::SeqCst);
    rig.w.k.node_down.store(true, Ordering::SeqCst);
    let _held = rig.duties.lock().unwrap();
    let cfg = rig.config.lock().unwrap();
    drop(cfg);
    for _ in 0..200 {
        let t = Instant::now();
        let s = rig.status();
        assert!(t.elapsed() < Duration::from_millis(100), "push_status took {:?}", t.elapsed());
        assert_eq!(s["autoRelay"]["state"], "catching_up", "{s}");
        assert_eq!(s["auto"], true);
    }
    // Let the job go: the reads end, the node is back.
    rig.w.k.read_ms.store(0, Ordering::SeqCst);
    rig.w.k.node_down.store(false, Ordering::SeqCst);
    drop(_held);
    rig.settle();
}

#[test]
fn the_duties_loop_runs_a_pass_every_tick_not_a_tick_after_each_pass() {
    // A pass of 120 ms, a tick of 200 ms: the passes begin 200 ms apart (the
    // tick), not 320 (a pass and a tick, as until v0.3.10).
    let starts = Mutex::new(Vec::new());
    let stop = AtomicBool::new(false);
    run_worker(Duration::from_millis(200), &stop, || {
        starts.lock().unwrap().push(Instant::now());
        thread::sleep(Duration::from_millis(120));
        if starts.lock().unwrap().len() == 5 {
            stop.store(true, Ordering::SeqCst);
        }
    });
    let starts = starts.into_inner().unwrap();
    let gaps: Vec<u128> = starts.windows(2).map(|w| (w[1] - w[0]).as_millis()).collect();
    assert!(gaps.iter().all(|g| (190..280).contains(g)), "{gaps:?}");

    // A pass longer than the tick is not followed at once: a rest of a quarter
    // of the tick, at least (a stalled LEZ is not hammered).
    let ends = Mutex::new(Vec::new());
    let begins = Mutex::new(Vec::new());
    let stop = AtomicBool::new(false);
    run_worker(Duration::from_millis(100), &stop, || {
        begins.lock().unwrap().push(Instant::now());
        thread::sleep(Duration::from_millis(250));
        ends.lock().unwrap().push(Instant::now());
        if ends.lock().unwrap().len() == 3 {
            stop.store(true, Ordering::SeqCst);
        }
    });
    let (begins, ends) = (begins.into_inner().unwrap(), ends.into_inner().unwrap());
    for i in 1..3 {
        let rest = (begins[i] - ends[i - 1]).as_millis();
        assert!((24..120).contains(&rest), "rest {rest} ms");
    }
}

#[test]
#[ignore = "a measurement, about a minute: cargo test --test catch_up -- --ignored --nocapture"]
fn pace_of_a_catch_up_against_a_pass_each_tick_at_a_slow_lez() {
    // A LEZ whose read takes 20 ms and whose block takes 1 s, and a tick of 2 s
    // (a tenth of the module's 20 s): 48 headers, in batches of 8, the claims'
    // windows running as time goes (a minute of the attestation's clock each
    // second), so that finalizing costs what it costs.
    let run = |catch_up: bool| -> Duration {
        let w = world(PowMode::FraudProof(params()), 48);
        w.k.read_ms.store(20, Ordering::SeqCst);
        w.k.send_ms.store(1000, Ordering::SeqCst);
        let rig = Rig::with(
            w,
            config(8, |_| {}),
            AutoPolicy { finalize_every: Duration::from_secs(2), ..AutoPolicy::default() },
        );
        staked(&rig.w, &rig.cfg());
        let done = Arc::new(AtomicBool::new(false));
        let clock = {
            let (lez, done) = (rig.w.lez.clone(), done.clone());
            thread::spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    lez.advance(WINDOW + 1000);
                    thread::sleep(Duration::from_secs(1));
                }
            })
        };
        let t = Instant::now();
        if catch_up {
            let out = rig.pass();
            assert!(matches!(out.relayed, Relayed::CatchUp { .. }));
            rig.settle();
        } else {
            // What the module did until v0.3.10: a batch a pass, a tick after it.
            let mut passes = 0;
            while rig.w.lez.sent("ClaimHeaders") < 6 {
                passes += 1;
                let mut d = rig.duties.lock().unwrap();
                let (_, errors) = rig.chain().tick_with(&mut d, false);
                assert!(errors.is_empty(), "{errors:?}");
                drop(d);
                thread::sleep(Duration::from_secs(2));
            }
            eprintln!("EMU {passes} passes");
        }
        let took = t.elapsed();
        done.store(true, Ordering::SeqCst);
        clock.join().unwrap();
        assert_eq!(rig.w.lez.sent("ClaimHeaders"), 6, "six batches of eight: {:?}", rig.w.lez.log());
        took
    };
    let by_pass = run(false);
    let by_job = run(true);
    eprintln!("EMU 48 headers: a batch a pass {by_pass:?}; a catch-up {by_job:?}");
}

#[test]
fn pass_modes_are_what_the_glue_asks_for() {
    // The manual and the automatic push are told apart for the pass.
    assert_ne!(PassMode::Push, PassMode::CatchUp);
    let _ = (ATT, NATIVE);
    let jobs = PushJobs::default();
    assert_eq!(jobs.kind(), PushKind::None);
    let job = jobs.start_auto().unwrap();
    assert_eq!((jobs.kind(), jobs.status()["auto"].clone()), (PushKind::Auto, json!(true)));
    jobs.finish(job, Ok((0, 0)));
    assert_eq!(jobs.kind(), PushKind::None);
    jobs.start().unwrap();
    assert_eq!((jobs.kind(), jobs.status()["auto"].clone()), (PushKind::Manual, json!(false)));
    let _ = Run::cache; // the step machine is linked
    let _: Option<Hash> = None;
}

#[test]
fn a_finalizing_the_wallet_refuses_in_a_catch_up_reaches_the_duties_and_the_status_then_clears() {
    // The job finalizes between its transactions on a copy of the duties: how
    // that goes (here, refused for cycles even for one claim) is merged into
    // the shared duties, which `push_status` reads, and the job goes on.
    let w = world(PowMode::FraudProof(params()), 24);
    let cfg = config(2, |_| {});
    let rig = Rig::new(w, cfg.clone());
    staked(&rig.w, &cfg);
    rig.w.k.send_ms.store(100, Ordering::SeqCst);
    rig.w.k.refuse_finalize.store(true, Ordering::SeqCst);
    let out = rig.pass();
    assert!(matches!(out.relayed, Relayed::CatchUp { .. }), "{:?}", out.relayed);
    rig.until("two batches of the job", |r| r.w.lez.sent("ClaimHeaders") >= 2);
    rig.w.lez.advance(WINDOW + 1000);
    rig.until("the failure is the duties'", |r| r.duties.lock().unwrap().state.finalize.failing.is_some());
    let f = rig.duties.lock().unwrap().state.finalize.json();
    assert!(f["error"].as_str().unwrap().contains("wallet FFI error 26"), "{f}");
    assert_eq!(f["batch"], 1, "down to one claim: {f}");
    assert_eq!(rig.w.lez.sent("FinalizeAll"), 0, "nothing was sent");
    assert!(rig.jobs.running() || rig.jobs.status()["failed"] == 0, "the job is not stopped by it: {}", rig.status());
    // The wallet takes them again: the failure clears, claims are finalized.
    rig.w.k.refuse_finalize.store(false, Ordering::SeqCst);
    rig.until("finalized", |r| r.w.lez.sent("FinalizeAll") >= 1);
    rig.until("the failure cleared", |r| r.duties.lock().unwrap().state.finalize.failing.is_none());
    rig.settle();
    assert_eq!(rig.jobs.status()["failed"], 0, "{}", rig.status());
}
