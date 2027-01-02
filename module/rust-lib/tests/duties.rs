//! The duties on a `FraudProof` attestation, against an in-memory LEZ that
//! runs every message as the program does (its claims alone, each declared
//! and fresh; deposits, payouts and burns on native balances, each account
//! declared) and a devnet chain as the node. RandomX is real, at
//! difficulty 1.
//!
//! An honest relayer module claims the node's headers and defends them; a
//! forger claims a forged header by hand; a watcher module finds it, refuses
//! to challenge a true claim, challenges the forged one when asked and plays
//! the dispute to the end, its duties reloaded midway; a wrongful
//! challenger loses its bond to the relayer's defence.
//!
//! `cargo test --no-default-features --test duties` (release builds of
//! RandomX: see `[profile.dev.package.monero-randomx]`).

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
};

use monero_attestation_module::{
    duties::{self, Duties, DutyEvent, Outcome, Reason, Role},
    state_account, AccountId, Block, Config, Lez, MoneroAttestation, Node, Result,
};
use monero_attestation_types::{
    applies, burn_account,
    devnet::{self, Relay},
    dry_run, record_account, Attestation, AttestationHead, AttestationMessage, Checkpoint, ClaimId, DisputeId,
    FraudProofParams, HeaderWork, Party, PowMode, Settlement, StakeStatus, Write,
};
use monero_lightclient::{block::hash_block, chain::seed_height, fraud::StepMachine, store::Partial, Hash};
use monero_randomx::{fraud::RandomX, prover::Run};
use serde_json::{json, Value};

const ATT: AccountId = *b"attestationattestationattestatio";
const NATIVE: AccountId = [0; 32];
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

#[derive(Default)]
struct Store {
    root: Vec<u8>,
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    balances: BTreeMap<AccountId, u128>,
    /// Messages run, by name.
    log: Vec<String>,
}

/// LEZ in memory, with a clock.
#[derive(Clone)]
struct FraudLez {
    s: Rc<RefCell<Store>>,
    clock: Rc<Cell<u64>>,
}

impl FraudLez {
    fn head(&self) -> AttestationHead {
        borsh::from_slice(&self.s.borrow().root).unwrap()
    }

    fn dry<T>(&self, f: impl FnMut(&mut Attestation) -> T) -> (T, Vec<monero_attestation_types::Claim>) {
        let head = self.head();
        let s = self.s.borrow();
        let (out, _, claims) = dry_run(&head, |k| Ok::<_, ()>(s.records.get(k).cloned()), f).unwrap();
        (out, claims)
    }

    fn balance(&self, a: &AccountId) -> u128 {
        self.s.borrow().balances.get(a).copied().unwrap_or_default()
    }

    /// Run `m` as the program does, with these accounts declared.
    fn run(&self, declared: &[(AccountId, AccountId, bool)], m: AttestationMessage) -> Result<()> {
        assert_eq!(declared[0], (state_account(&ATT), ATT, false), "the root first");
        let signed = |a: &AccountId| declared.contains(&(*a, ATT, true));
        let name = format!("{m:?}").split([' ', '{']).next().unwrap().to_string();
        let claims = m.claims().ok_or("no claims")?.to_vec();
        let mut s = self.s.borrow_mut();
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
        let clock = self.clock.get();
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
            M::ClaimHeader { claimant, now, header, tx_root, tx_count, work, .. } => {
                need(&claimant)?;
                att.claim_header(&claimant, &header, &tx_root, tx_count, &work, now).map_err(e)?;
            }
            M::ClaimHeaders { claimant, now, headers, .. } => {
                need(&claimant)?;
                att.claim_headers(&claimant, &headers, now).map_err(e)?;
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
            m => return Err(format!("not a fraud-proof message: {m:?}")),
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
        s.log.push(name);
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

impl Lez for FraudLez {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        assert_eq!(root, 0);
        let h = |s: &String| monero_attestation_module::hash(s).unwrap();
        let declared: Vec<(AccountId, AccountId, bool)> =
            accounts.iter().zip(&actor_programs).zip(signers).map(|((a, p), s)| (h(a), h(p), s)).collect();
        self.run(&declared, borsh::from_slice(&message).map_err(|e| e.to_string())?)?;
        Ok(json!({ "success": true }))
    }

    fn account(&self, id: &str) -> Result<Value> {
        let s = self.s.borrow();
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

    fn now_ms(&self) -> Result<u64> {
        Ok(self.clock.get())
    }
}

/// The devnet chain's main chain as the node, the checkpoint's seeds below.
#[derive(Clone)]
struct DevNode {
    relay: Rc<RefCell<Relay>>,
    seeds: Vec<(u64, Hash)>,
}

impl Node for DevNode {
    fn json_rpc(&self, method: &str, _: Value) -> Result<Value> {
        Err(format!("devnet: no {method}"))
    }

    fn endpoint(&self, path: &str, _: Value) -> Result<Value> {
        Err(format!("devnet: no {path}"))
    }

    fn count(&self) -> Result<u64> {
        Ok(self.relay.borrow().chain.tip().height + 1)
    }

    fn block(&self, height: u64) -> Result<Block> {
        let r = self.relay.borrow();
        let hash = *r.chain.main_hash(height).ok_or("no such block")?;
        let (header, leaves) = r.block(&hash).ok_or("a checkpoint block")?;
        Ok(Block { height, hash, header: header.to_vec(), tx_hashes: leaves.to_vec() })
    }

    fn hash_at(&self, height: u64) -> Result<Hash> {
        if let Some(h) = self.relay.borrow().chain.main_hash(height) {
            return Ok(*h);
        }
        self.seeds.iter().find(|s| s.0 == height).map(|s| s.1).ok_or(format!("no block {height}"))
    }
}

fn blob(h: &devnet::Header) -> Vec<u8> {
    hash_block(&h.header, &h.tx_root, h.tx_count).unwrap().pow_blob
}

fn tick(m: &MoneroAttestation<DevNode, FraudLez>, d: &mut Duties) -> Vec<DutyEvent> {
    let (events, errors) = m.tick(d);
    assert!(errors.is_empty(), "{errors:?}");
    events
}

#[test]
fn the_duties_find_a_forged_header_and_play_the_disputes() {
    let (r, w, f, x) = ([0x61; 32], [0x62; 32], [0x63; 32], [0x64; 32]);
    // Difficulty 1 a block: any RandomX hash meets it.
    let mut cp: Checkpoint = devnet::checkpoint();
    for (i, e) in cp.entries.iter_mut().enumerate() {
        e.cumulative_difficulty = i as u128 + 1;
    }
    let tip = *cp.entries.last().unwrap();
    let clock = Rc::new(Cell::new(tip.timestamp * 1000 + 1000));
    let att = cp.start(PowMode::FraudProof(params()), clock.get()).unwrap();
    let store = Store {
        root: borsh::to_vec(&att.head()).unwrap(),
        records: att.records().into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
        balances: [r, w, f, x].iter().map(|a| (*a, 10 * STAKE)).collect(),
        log: Vec::new(),
    };
    let lez = FraudLez { s: Rc::new(RefCell::new(store)), clock: clock.clone() };
    let relay = Rc::new(RefCell::new(Relay::at(&cp)));
    let node = DevNode {
        relay: relay.clone(),
        seeds: cp.seeds.iter().copied().chain(cp.entries.iter().map(|e| (e.height, e.hash))).collect(),
    };
    let dir = std::env::temp_dir().join(format!("attestation-module-duties-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let module = |who: AccountId, relay: bool, watch: bool| MoneroAttestation {
        node: node.clone(),
        lez: lez.clone(),
        config: Config {
            network: "mainnet".into(),
            account: hex::encode(who),
            attestation: hex::encode(ATT),
            auto_relay: relay,
            auto_watch: watch,
            auto_defend: true,
            batch: 2,
            ..Config::default()
        },
    };
    let (rm, wm, fm) = (module(r, true, false), module(w, false, true), module(f, false, false));
    let mut rd = Duties::load(Some(dir.join("r.json")));
    let w_path = dir.join("w.json");
    let mut wd = Duties::load(Some(w_path.clone()));

    // The relayer stakes and claims the seed's cache and two headers.
    assert_eq!(rm.stake().unwrap(), STAKE);
    assert_eq!(fm.stake().unwrap(), STAKE);
    for _ in 0..3 {
        relay.borrow_mut().next(&[]);
    }
    clock.set(clock.get() + 3 * devnet::BLOCK_TIME * 1000);
    tick(&rm, &mut rd);
    assert_eq!(rd.state.own.len(), 3, "a cache claim and two headers: {:?}", rd.state.own);
    let first = rd.state.own.iter().find(|c| c.block.is_some_and(|b| b.0 == tip.height + 1)).unwrap().id;
    let cache = rd.state.caches[0].2;
    assert!(wm.watch(&mut wd).unwrap().0.is_empty(), "the relayer's claims are true");

    // The forger claims a sibling of the relayer's first header, its RandomX
    // hash forged.
    let key = node.hash_at(seed_height(tip.height + 1)).unwrap();
    let seed = duties::seed(&key).unwrap();
    let mut fork = Relay::at(&cp);
    let forged_header = fork.next_on(tip.hash, &[[0xf0; 32]]);
    let (_, steps) = duties::true_hash(&seed, &blob(&forged_header));
    let work = HeaderWork { r: [0; 32], steps, cache, parent: None };
    let now = clock.get();
    let h = &forged_header;
    let (out, claims) = lez.dry(|a| a.claim_header(&f, &h.header, &h.tx_root, h.tx_count, &work, now));
    let forged = out.unwrap();
    let m = AttestationMessage::ClaimHeader {
        claimant: f,
        now,
        header: h.header.clone(),
        tx_root: h.tx_root,
        tx_count: h.tx_count,
        work,
        claims,
    };
    lez.by_hand(Some(f), false, None, m);

    // The watcher finds it, once; challenges only it, when asked.
    let (found, events) = wm.watch(&mut wd).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].claim, found[0].reason, found[0].target), (forged, Reason::InvalidPow, Some(forged)));
    assert_eq!(found[0].relayer, f);
    assert_eq!(found[0].challenge_bond, BOND);
    let DutyEvent::FraudDetected(v) = &events[0] else { panic!("{events:?}") };
    assert_eq!((v["reason"].as_str(), v["challengeable"].as_bool()), (Some("invalid_pow"), Some(true)));
    assert_eq!(v["height"], json!(tip.height + 1));
    assert!(wm.watch(&mut wd).unwrap().1.is_empty(), "announced once");

    // headers: the tip final, and at the next height both pending claims,
    // each with its relayer and window; the relayer's own marked ours.
    let hs = rm.headers(&ATT, tip.height, tip.height + 2).unwrap();
    assert_eq!(hs.iter().map(|h| h.height).collect::<Vec<_>>(), vec![tip.height, tip.height + 1, tip.height + 2]);
    assert_eq!(hs[0].block.map(|b| (b.hash, b.timestamp)), Some((tip.hash, tip.timestamp)));
    assert!(hs[0].claims.is_empty());
    assert_eq!(hs[1].block, None);
    let mut at_next: Vec<(ClaimId, AccountId)> = hs[1].claims.iter().map(|c| (c.claim, c.relayer)).collect();
    at_next.sort();
    let mut want = vec![(first, r), (forged, f)];
    want.sort();
    assert_eq!(at_next, want);
    let fc = hs[1].claims.iter().find(|c| c.claim == forged).unwrap();
    assert_eq!(
        fc.hash,
        hash_block(&forged_header.header, &forged_header.tx_root, forged_header.tx_count).unwrap().hash
    );
    assert_eq!(fc.claimed_at, Some(now));
    assert_eq!(fc.window_ends_at, Some(now + WINDOW));
    assert_eq!(fc.disputes, 0);
    assert_eq!(hs[2].claims.len(), 1, "the relayer's second header");
    let v = hs[1].to_json(Some(&r));
    let ours: Vec<(String, bool)> = v["claims"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["relayer"].as_str().unwrap().to_string(), c["ours"].as_bool().unwrap()))
        .collect();
    assert!(ours.contains(&(hex::encode(r), true)) && ours.contains(&(hex::encode(f), false)), "{v}");
    assert_eq!(v["block"], Value::Null);
    assert!(rm.headers(&ATT, 5, 4).is_err() && rm.headers(&ATT, 0, 32).is_err());
    assert!(tick(&wm, &mut wd).is_empty(), "watching never challenges");
    let refused = wm.challenge(&mut wd, &ATT, &first).unwrap_err();
    assert!(refused.contains("true"), "{refused}");
    wm.challenge(&mut wd, &ATT, &forged).unwrap();
    let w_dispute: DisputeId = (forged, w);

    // A wrongful challenger of the relayer's first claim, steering to step
    // 1000.
    let now = clock.get();
    let (out, claims) = lez.dry(|a| a.challenge(&x, &first, &RandomX, now));
    let x_dispute = out.unwrap();
    lez.by_hand(Some(x), true, None, AttestationMessage::Challenge { challenger: x, now, claim: first, claims });

    // The forger answers with roots true up to 100 steps before the end.
    let forge_from = steps - 100;
    let mut f_run = Run::hash(seed.sealed.clone(), &blob(&forged_header));
    let mut f_root = |p: u64| {
        if p >= forge_from {
            let mut r = [0xf0; 32];
            r[..8].copy_from_slice(&p.to_le_bytes());
            r
        } else {
            f_run.root_at(p)
        }
    };
    let mut rounds = 0;
    loop {
        rounds += 1;
        assert!(rounds < 40, "the disputes do not end");
        clock.set(clock.get() + 1000);
        let now = clock.get();
        let (d, _) = lez.dry(|a| a.fraud().dispute(&w_dispute).cloned());
        if let Some(d) = d.filter(|d| d.turn == Party::Claimant) {
            if d.hi - d.lo >= 2 {
                let parts = d.parts(SPLIT);
                let roots: Vec<Hash> = d.points(parts)[1..parts as usize].iter().map(|&p| f_root(p)).collect();
                let (out, claims) = lez.dry(|a| a.bisect(&f, &w_dispute, roots.clone(), now));
                out.unwrap();
                let m = AttestationMessage::Bisect { caller: f, now, dispute: w_dispute, roots, claims };
                lez.by_hand(Some(f), false, None, m);
            } else {
                assert_eq!(d.lo, forge_from - 1, "the watcher narrowed to the first forged step");
                let witness = Run::hash(seed.sealed.clone(), &blob(&forged_header)).witness_at(d.lo);
                let (out, claims) = lez.dry(|a| a.one_step(&f, &w_dispute, &witness, &RandomX, now));
                let paid = out.unwrap();
                let m = AttestationMessage::OneStep { caller: f, now, dispute: w_dispute, witness, claims };
                lez.by_hand(Some(f), false, Some(&paid), m);
            }
        }
        let (d, _) = lez.dry(|a| a.fraud().dispute(&x_dispute).cloned());
        if let Some(d) = d.filter(|d| d.turn == Party::Challenger) {
            let parts = d.parts(SPLIT);
            let points = d.points(parts);
            let t = 1000u64.clamp(d.lo, d.hi - 1);
            let index = (0..parts).find(|&j| points[j as usize] <= t && t < points[j as usize + 1]).unwrap();
            let (out, claims) = lez.dry(|a| a.choose(&x, &x_dispute, index, now));
            out.unwrap();
            lez.by_hand(
                Some(x),
                false,
                None,
                AttestationMessage::Choose { caller: x, now, dispute: x_dispute, index, claims },
            );
        }
        tick(&rm, &mut rd);
        if rounds == 3 {
            // The watcher restarts: its disputes come back from disk.
            wd = Duties::load(Some(w_path.clone()));
            assert_eq!(wd.state.disputes.len(), 1);
        }
        tick(&wm, &mut wd);
        let open = |id: &DisputeId| lez.dry(|a| a.fraud().dispute(id).is_some()).0;
        if !open(&w_dispute) && !open(&x_dispute) {
            break;
        }
    }
    let st = wm.dispute_status(&wd, &ATT, &forged).unwrap();
    assert_eq!((st["outcome"].as_str(), st["role"].as_str()), (Some("won"), Some("challenger")), "{st}");
    assert!(st["rounds"].as_u64().unwrap() >= 4, "{st}");
    let rx = rd.state.disputes.iter().find(|d| d.challenger == x).unwrap();
    assert_eq!((rx.role, rx.outcome), (Role::Claimant, Outcome::Won));
    let (fs, _) = lez.dry(|a| a.fraud().stake(&f).copied());
    assert_eq!(fs.unwrap().status, StakeStatus::Slashed);

    // Balances: the watcher took half the forger's stake, the relayer the
    // wrongful challenger's bond; half the stake burnt.
    assert_eq!(lez.balance(&w), 10 * STAKE + STAKE / 2);
    assert_eq!(lez.balance(&r), 9 * STAKE + BOND);
    assert_eq!(lez.balance(&x), 10 * STAKE - BOND);
    assert_eq!(lez.balance(&burn_account(&ATT)), STAKE / 2);

    // The relayer finalizes its claims and claims the third block.
    clock.set(clock.get() + 2 * WINDOW);
    tick(&rm, &mut rd);
    tick(&rm, &mut rd);
    clock.set(clock.get() + 2 * WINDOW);
    tick(&rm, &mut rd);
    assert_eq!(lez.head().chain.tip.height, tip.height + 3);
    assert!(rd.state.own.is_empty(), "{:?}", rd.state.own);
    // Finalized: each height's main-chain block, the claims gone with them.
    let hs = rm.headers(&ATT, tip.height + 1, tip.height + 3).unwrap();
    for (i, h) in hs.iter().enumerate() {
        let want = node.hash_at(tip.height + 1 + i as u64).ok();
        assert_eq!(h.block.map(|b| b.hash), want, "height {}", h.height);
        assert!(h.block.unwrap().timestamp > tip.timestamp);
        assert!(h.claims.is_empty());
    }
    assert!(wm.watch(&mut wd).unwrap().0.is_empty());
    let log = lez.s.borrow().log.clone();
    for m in ["ClaimCache", "ClaimHeaders", "Challenge", "Bisect", "Choose", "OneStep", "FinalizeAll"] {
        assert!(log.iter().any(|l| l == m), "{m} sent: {log:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_header_off_the_node_chain_is_not_challengeable() {
    assert!(!Reason::NotOnMainChain.challengeable());
    assert!(Reason::InvalidPow.challengeable() && Reason::InvalidCache.challengeable());
    assert_eq!(serde_json::to_value(Reason::NotOnMainChain).unwrap(), json!("not_on_main_chain"));
    assert_eq!(serde_json::to_value(Outcome::Won).unwrap(), json!("won"));
}

#[test]
fn duties_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("attestation-module-restart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("duties.json");
    let mut d = Duties::load(Some(path.clone()));
    assert_eq!(d.state, Default::default());
    d.state.reported.push([3; 32]);
    d.state.disputes.push(duties::DisputeEntry {
        program: ATT,
        claim: [4; 32],
        challenger: [5; 32],
        role: Role::Challenger,
        outcome: Outcome::Open,
        rounds: 2,
        last: None,
        block: Some((7, [6; 32])),
        reason: Some("invalid_pow".into()),
        note: "chose [0, 10]".into(),
        due: None,
    });
    d.save().unwrap();
    assert_eq!(Duties::load(Some(path)).state, d.state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn push_headers_claims_up_to_a_height_then_stops() {
    let r = [0x61; 32];
    let mut cp: Checkpoint = devnet::checkpoint();
    for (i, e) in cp.entries.iter_mut().enumerate() {
        e.cumulative_difficulty = i as u128 + 1;
    }
    let tip = *cp.entries.last().unwrap();
    let clock = Rc::new(Cell::new(tip.timestamp * 1000 + 1000));
    let att = cp.start(PowMode::FraudProof(params()), clock.get()).unwrap();
    let store = Store {
        root: borsh::to_vec(&att.head()).unwrap(),
        records: att.records().into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
        balances: [(r, 10 * STAKE)].into_iter().collect(),
        log: Vec::new(),
    };
    let lez = FraudLez { s: Rc::new(RefCell::new(store)), clock: clock.clone() };
    let relay = Rc::new(RefCell::new(Relay::at(&cp)));
    let node = DevNode {
        relay: relay.clone(),
        seeds: cp.seeds.iter().copied().chain(cp.entries.iter().map(|e| (e.height, e.hash))).collect(),
    };
    let rm = MoneroAttestation {
        node: node.clone(),
        lez: lez.clone(),
        config: Config {
            network: "mainnet".into(),
            account: hex::encode(r),
            attestation: hex::encode(ATT),
            batch: 2,
            ..Config::default()
        },
    };
    let mut d = Duties::load(None);
    for _ in 0..6 {
        relay.borrow_mut().next(&[]);
    }
    clock.set(clock.get() + 6 * devnet::BLOCK_TIME * 1000);
    let err = rm.push_headers(&mut d, tip.height + 3).unwrap_err();
    assert!(err.contains("not staked"), "{err}");

    rm.stake().unwrap();
    // Three heights in batches of two: two ClaimHeaders, then it stops.
    assert_eq!(rm.push_headers(&mut d, tip.height + 3).unwrap(), (tip.height + 1, tip.height + 4));
    let mut claimed: Vec<u64> = d.state.own.iter().filter_map(|c| c.block.map(|b| b.0)).collect();
    claimed.sort();
    assert_eq!(claimed, vec![tip.height + 1, tip.height + 2, tip.height + 3]);
    let log = lez.s.borrow().log.clone();
    assert_eq!(log.iter().filter(|l| *l == "ClaimHeaders").count(), 2, "{log:?}");
    // Nothing missing up to there now; beyond the node's tip it stops at it.
    assert_eq!(rm.push_headers(&mut d, tip.height + 3).unwrap(), (tip.height + 4, tip.height + 4));
    assert_eq!(rm.push_headers(&mut d, tip.height + 100).unwrap(), (tip.height + 4, tip.height + 7));
    let hs = rm.headers(&ATT, tip.height + 1, tip.height + 6).unwrap();
    assert!(hs.iter().all(|h| h.claims.len() == 1 && h.claims[0].relayer == r), "{hs:?}");
}

#[test]
fn a_push_job_claims_on_a_copy_and_merges_its_claims_into_the_duties() {
    use monero_attestation_module::jobs::{run_push, PushJobs};
    use std::sync::Mutex;

    let r = [0x61; 32];
    let mut cp: Checkpoint = devnet::checkpoint();
    for (i, e) in cp.entries.iter_mut().enumerate() {
        e.cumulative_difficulty = i as u128 + 1;
    }
    let tip = *cp.entries.last().unwrap();
    let clock = Rc::new(Cell::new(tip.timestamp * 1000 + 1000));
    let att = cp.start(PowMode::FraudProof(params()), clock.get()).unwrap();
    let store = Store {
        root: borsh::to_vec(&att.head()).unwrap(),
        records: att.records().into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
        balances: [(r, 10 * STAKE)].into_iter().collect(),
        log: Vec::new(),
    };
    let lez = FraudLez { s: Rc::new(RefCell::new(store)), clock: clock.clone() };
    let relay = Rc::new(RefCell::new(Relay::at(&cp)));
    let node = DevNode {
        relay: relay.clone(),
        seeds: cp.seeds.iter().copied().chain(cp.entries.iter().map(|e| (e.height, e.hash))).collect(),
    };
    let rm = MoneroAttestation {
        node,
        lez: lez.clone(),
        config: Config {
            network: "mainnet".into(),
            account: hex::encode(r),
            attestation: hex::encode(ATT),
            batch: 2,
            ..Config::default()
        },
    };
    for _ in 0..6 {
        relay.borrow_mut().next(&[]);
    }
    clock.set(clock.get() + 6 * devnet::BLOCK_TIME * 1000);
    let (jobs, shared, seen) = (PushJobs::default(), Mutex::new(Duties::load(None)), Mutex::default());

    // Not staked: the job fails before its plan, with the reason.
    let job = jobs.start().unwrap();
    run_push(&jobs, job, &rm, &shared, &seen, tip.height + 3);
    let s = jobs.status();
    assert_eq!(s["state"], "failed");
    assert!(s["lastError"].as_str().unwrap().contains("not staked"), "{s}");

    rm.stake().unwrap();
    let job = jobs.start().unwrap();
    run_push(&jobs, job, &rm, &shared, &seen, tip.height + 3);
    // Three heights in batches of two: two transactions, three headers.
    let s = jobs.status();
    assert_eq!((s["state"].clone(), s["total"].clone(), s["sent"].clone()), ("done".into(), 3.into(), 3.into()));
    assert_eq!((s["transactions"].clone(), s["failed"].clone()), (2.into(), 0.into()));
    assert_eq!(s["heightsDone"], json!({ "from": tip.height + 1, "to": tip.height + 4 }));
    // The job worked on a copy: what it claimed is in the duties, and in what
    // the calls read while the duties are held.
    let mut claimed: Vec<u64> = shared.lock().unwrap().state.own.iter().filter_map(|c| c.block.map(|b| b.0)).collect();
    claimed.sort();
    assert_eq!(claimed, vec![tip.height + 1, tip.height + 2, tip.height + 3]);
    assert_eq!(*seen.lock().unwrap(), shared.lock().unwrap().state);
    let caches = shared.lock().unwrap().state.caches.len();
    assert!(caches >= 1, "its cache claim is kept");
    // A second push goes on from them, claiming nothing twice.
    let job = jobs.start().unwrap();
    run_push(&jobs, job, &rm, &shared, &seen, tip.height + 5);
    let s = jobs.status();
    assert_eq!((s["state"].clone(), s["sent"].clone()), ("done".into(), 2.into()));
    assert_eq!(shared.lock().unwrap().state.own.iter().filter(|c| c.block.is_some()).count(), 5);
    assert_eq!(shared.lock().unwrap().state.caches.len(), caches);
}

/// The moves of a dispute among the messages run.
fn dispute_moves(lez: &FraudLez) -> Vec<String> {
    let moves = ["Bisect", "OneStep", "Choose", "Timeout", "CloseDispute"];
    lez.s.borrow().log.iter().filter(|l| moves.contains(&l.as_str())).cloned().collect()
}

#[test]
fn disputes_are_answered_on_their_own_only_with_auto_defend() {
    assert!(!Config::default().auto_defend, "off by default");
    let c: Config = serde_json::from_str(r#"{ "network": "mainnet" }"#).unwrap();
    assert!(!c.auto_defend);
    let c: Config = serde_json::from_str(r#"{ "autoDefend": true }"#).unwrap();
    assert!(c.auto_defend);
    assert_eq!(serde_json::to_value(&c).unwrap()["autoDefend"], json!(true));

    let (r, x) = ([0x61; 32], [0x64; 32]);
    let mut cp: Checkpoint = devnet::checkpoint();
    for (i, e) in cp.entries.iter_mut().enumerate() {
        e.cumulative_difficulty = i as u128 + 1;
    }
    let tip = *cp.entries.last().unwrap();
    let clock = Rc::new(Cell::new(tip.timestamp * 1000 + 1000));
    let att = cp.start(PowMode::FraudProof(params()), clock.get()).unwrap();
    let store = Store {
        root: borsh::to_vec(&att.head()).unwrap(),
        records: att.records().into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
        balances: [r, x].iter().map(|a| (*a, 10 * STAKE)).collect(),
        log: Vec::new(),
    };
    let lez = FraudLez { s: Rc::new(RefCell::new(store)), clock: clock.clone() };
    let relay = Rc::new(RefCell::new(Relay::at(&cp)));
    let node = DevNode {
        relay: relay.clone(),
        seeds: cp.seeds.iter().copied().chain(cp.entries.iter().map(|e| (e.height, e.hash))).collect(),
    };
    let module = |who: AccountId, relay: bool, defend: bool| MoneroAttestation {
        node: node.clone(),
        lez: lez.clone(),
        config: Config {
            network: "mainnet".into(),
            account: hex::encode(who),
            attestation: hex::encode(ATT),
            auto_relay: relay,
            auto_defend: defend,
            batch: 2,
            ..Config::default()
        },
    };
    // The relayer relays on its own but answers no dispute on its own.
    let (rm, rm_auto) = (module(r, true, false), module(r, true, true));
    let (xm, xm_auto) = (module(x, false, false), module(x, false, true));
    let mut rd = Duties::load(None);
    let mut xd = Duties::load(None);
    rm.stake().unwrap();
    for _ in 0..3 {
        relay.borrow_mut().next(&[]);
    }
    clock.set(clock.get() + 3 * devnet::BLOCK_TIME * 1000);
    tick(&rm, &mut rd);
    let first = rd.state.own.iter().find(|c| c.block.is_some_and(|b| b.0 == tip.height + 1)).unwrap();
    let (first, first_block) = (first.id, first.block);
    assert!(rm.awaiting(&rd).unwrap().as_array().unwrap().is_empty());

    // A challenger (by hand) challenges the relayer's true first claim.
    let now = clock.get();
    let (out, claims) = lez.dry(|a| a.challenge(&x, &first, &RandomX, now));
    out.unwrap();
    lez.by_hand(Some(x), true, None, AttestationMessage::Challenge { challenger: x, now, claim: first, claims });
    assert!(dispute_moves(&lez).is_empty());

    // Without auto_defend the duties read the dispute and send nothing,
    // pass after pass; what awaits is listed, with its deadline.
    for _ in 0..3 {
        clock.set(clock.get() + 1000);
        let events = tick(&rm, &mut rd);
        assert!(events.len() <= 2, "{events:?}");
        assert_eq!(rd.state.disputes.len(), 1);
        assert!(dispute_moves(&lez).is_empty(), "{:?}", dispute_moves(&lez));
    }
    let due = rm.awaiting(&rd).unwrap();
    let due = due.as_array().unwrap();
    assert_eq!(due.len(), 1, "{due:?}");
    let d = &due[0];
    assert_eq!(
        (d["move"].as_str(), d["role"].as_str(), d["turn"].as_str()),
        (Some("bisect"), Some("claimant"), Some("ours"))
    );
    assert_eq!(d["claim"], json!(hex::encode(first)));
    assert_eq!(d["account"], json!(hex::encode(r)));
    assert_eq!(d["height"], json!(first_block.map(|b| b.0)));
    let (deadline, now_ms, left) =
        (d["deadline"].as_u64().unwrap(), d["now"].as_u64().unwrap(), d["timeLeft"].as_u64().unwrap());
    assert_eq!(left, deadline - now_ms);
    assert!(left > 0 && left <= RESPONSE, "{left}");
    assert_eq!(rm.dispute_status(&rd, &ATT, &first).unwrap()["move"], json!("bisect"));

    // A person answers: exactly one move, then nothing awaits.
    assert!(rm.respond(&mut rd, &ATT, &[9; 32], None).is_err(), "no such dispute");
    let (kind, event) = rm.respond(&mut rd, &ATT, &first, None).unwrap();
    assert_eq!(kind, duties::MoveKind::Bisect);
    let DutyEvent::DisputeChanged(v) = event else { panic!() };
    assert_eq!(v["rounds"], json!(1));
    assert_eq!(dispute_moves(&lez), vec!["Bisect"]);
    assert!(rm.awaiting(&rd).unwrap().as_array().unwrap().is_empty());
    let nothing = rm.respond(&mut rd, &ATT, &first, None).unwrap_err();
    assert!(nothing.contains("no move is due"), "{nothing}");
    assert_eq!(dispute_moves(&lez), vec!["Bisect"], "a refused response sends nothing");
    clock.set(clock.get() + 1000);
    tick(&rm, &mut rd);
    assert_eq!(dispute_moves(&lez), vec!["Bisect"]);

    // The challenger's side: x's module started the dispute (its entry, as
    // `challenge` makes it) and, without auto_defend, does not choose.
    xd.state.disputes.push(duties::DisputeEntry {
        program: ATT,
        claim: first,
        challenger: x,
        role: Role::Challenger,
        outcome: Outcome::Open,
        rounds: 0,
        last: None,
        block: first_block,
        reason: Some("invalid_pow".into()),
        note: "challenged: the bond is posted".into(),
        due: None,
    });
    for _ in 0..2 {
        clock.set(clock.get() + 1000);
        tick(&xm, &mut xd);
    }
    assert_eq!(dispute_moves(&lez), vec!["Bisect"], "no choice without auto_defend");
    let due = xm.awaiting(&xd).unwrap();
    assert_eq!(due.as_array().unwrap().len(), 1, "{due}");
    assert_eq!((due[0]["move"].as_str(), due[0]["role"].as_str()), (Some("choose"), Some("challenger")));
    assert_eq!(due[0]["account"], json!(hex::encode(x)));
    let (kind, _) = xm.respond(&mut xd, &ATT, &first, None).unwrap();
    assert_eq!(kind, duties::MoveKind::Choose);
    assert_eq!(dispute_moves(&lez), vec!["Bisect", "Choose"]);
    assert!(xm.awaiting(&xd).unwrap().as_array().unwrap().is_empty());

    // With auto_defend the duties answer as before: the relayer bisects
    // again, the challenger chooses, each pass.
    clock.set(clock.get() + 1000);
    tick(&rm_auto, &mut rd);
    assert_eq!(dispute_moves(&lez), vec!["Bisect", "Choose", "Bisect"]);
    clock.set(clock.get() + 1000);
    tick(&xm_auto, &mut xd);
    assert_eq!(dispute_moves(&lez), vec!["Bisect", "Choose", "Bisect", "Choose"]);
    assert!(rm_auto.awaiting(&rd).unwrap().as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// What a pass reads.

/// LEZ that counts the account reads (`lez_core` answers one call at a time,
/// so each read waits behind the others and the push's transactions): which
/// account each was.
#[derive(Clone)]
struct Counted {
    inner: FraudLez,
    reads: Rc<RefCell<Vec<String>>>,
}

impl Counted {
    /// The reads since the last call, as their number.
    fn take(&self) -> usize {
        self.reads.borrow_mut().drain(..).count()
    }
}

impl Lez for Counted {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        self.inner.send(accounts, root, signers, message, actor_programs)
    }

    fn account(&self, id: &str) -> Result<Value> {
        self.reads.borrow_mut().push(id.to_owned());
        self.inner.account(id)
    }

    fn now_ms(&self) -> Result<u64> {
        self.inner.now_ms()
    }
}

/// A relayer with `stale` claims that someone else finalized (the duties still
/// list them) and `fresh` in their challenge window, on a node that has more.
struct Scene {
    lez: FraudLez,
    clock: Rc<Cell<u64>>,
    counted: Counted,
    node: DevNode,
    m: MoneroAttestation<DevNode, Counted>,
    d: Duties,
    tip: u64,
}

fn scene(stale: u64, fresh: u64, more: u64, config: impl FnOnce(&mut Config)) -> Scene {
    let r = [0x61; 32];
    let mut cp: Checkpoint = devnet::checkpoint();
    for (i, e) in cp.entries.iter_mut().enumerate() {
        e.cumulative_difficulty = i as u128 + 1;
    }
    let tip = *cp.entries.last().unwrap();
    let clock = Rc::new(Cell::new(tip.timestamp * 1000 + 1000));
    let att = cp.start(PowMode::FraudProof(params()), clock.get()).unwrap();
    let store = Store {
        root: borsh::to_vec(&att.head()).unwrap(),
        records: att.records().into_iter().filter_map(|(k, v)| Some((k, v?))).collect(),
        balances: [(r, 10 * STAKE)].into_iter().collect(),
        log: Vec::new(),
    };
    let lez = FraudLez { s: Rc::new(RefCell::new(store)), clock: clock.clone() };
    let counted = Counted { inner: lez.clone(), reads: Rc::default() };
    let relay = Rc::new(RefCell::new(Relay::at(&cp)));
    let node = DevNode {
        relay: relay.clone(),
        seeds: cp.seeds.iter().copied().chain(cp.entries.iter().map(|e| (e.height, e.hash))).collect(),
    };
    let mut cfg = Config {
        network: "mainnet".into(),
        account: hex::encode(r),
        attestation: hex::encode(ATT),
        auto_watch: true,
        batch: 8,
        ..Config::default()
    };
    config(&mut cfg);
    let m = MoneroAttestation { node: node.clone(), lez: counted.clone(), config: cfg };
    let mut d = Duties::load(None);
    for _ in 0..stale + fresh + more {
        relay.borrow_mut().next(&[]);
    }
    clock.set(clock.get() + (stale + fresh + more) * devnet::BLOCK_TIME * 1000);
    m.stake().unwrap();
    if stale > 0 {
        m.push_headers(&mut d, tip.height + stale).unwrap();
        // Their windows run, and another relayer's finalizing ends them: the
        // account's duties still list them.
        clock.set(clock.get() + WINDOW + 1000);
        let mut ids: Vec<ClaimId> = d.state.own.iter().map(|c| c.id).collect();
        ids.sort_by_key(|id| d.state.own.iter().find(|c| c.id == *id).and_then(|c| c.block).map_or(0, |b| b.0 + 1));
        let now = clock.get();
        let (out, claims) = lez.dry(|a| a.finalize_all(&ids, now));
        out.unwrap();
        lez.by_hand(None, false, None, AttestationMessage::FinalizeAll { now, ids, claims });
    }
    if fresh > 0 {
        m.push_headers(&mut d, tip.height + stale + fresh).unwrap();
    }
    counted.take();
    Scene { lez, clock, counted, node, m, d, tip: tip.height }
}

impl Scene {
    /// The accounts of the claim records of the account's claims now.
    fn claim_accounts(&self) -> std::collections::BTreeSet<String> {
        self.d
            .state
            .own
            .iter()
            .map(|c| hex::encode(record_account(&ATT, &monero_attestation_types::claim_key(&c.id))))
            .collect()
    }

    /// Each of `n` passes, a few seconds apart: how many reads, and how many
    /// of them of the claims in `claims`.
    fn passes_of(
        &mut self,
        n: usize,
        pushing: bool,
        claims: &std::collections::BTreeSet<String>,
    ) -> Vec<(usize, usize)> {
        (0..n)
            .map(|_| {
                self.clock.set(self.clock.get() + 1000);
                let (_, errors) = self.m.tick_with(&mut self.d, pushing);
                assert!(errors.is_empty(), "{errors:?}");
                let reads: Vec<String> = self.counted.reads.borrow_mut().drain(..).collect();
                (reads.len(), reads.iter().filter(|r| claims.contains(*r)).count())
            })
            .collect()
    }
}

#[test]
fn a_pass_reads_the_claims_that_can_still_change_not_all_it_owns() {
    // Claims that are final (finalized by another) are read to be sure, in two
    // passes, and forgotten: from then on a pass reads the claims that can
    // still change, and what the chain needs, whatever the number of the
    // final ones.
    let fresh = 3;
    let mut few = scene(2, fresh, 0, |_| {});
    let mut many = scene(12, fresh, 0, |_| {});
    // The cache claim is among the own claims, and final with the headers.
    assert_eq!((few.d.state.own.len() as u64, many.d.state.own.len() as u64), (2 + fresh + 1, 12 + fresh + 1));
    let (few_claims, many_claims) = (few.claim_accounts(), many.claim_accounts());
    let few_passes = few.passes_of(4, false, &few_claims);
    let many_passes = many.passes_of(4, false, &many_claims);
    eprintln!("(reads, of them claims) a pass, 2 final and {fresh} pending: {few_passes:?}");
    eprintln!("(reads, of them claims) a pass, 12 final and {fresh} pending: {many_passes:?}");
    let claims = |p: &[(usize, usize)]| p.iter().map(|r| r.1 as u64).collect::<Vec<_>>();
    // The first pass reads each claim once (the cache claim, final, is
    // forgotten at once); the second the final headers again, to be sure; then
    // only the pending ones.
    assert_eq!(claims(&few_passes), vec![2 + fresh + 1, 2 + fresh, fresh, fresh]);
    assert_eq!(claims(&many_passes), vec![12 + fresh + 1, 12 + fresh, fresh, fresh]);
    assert_eq!(many.d.state.own.len() as u64, fresh, "{:?}", many.d.state.own);
    // The rest of a pass: the head, and the watch's index reads (the fork
    // bound below the tip at most, the pending heights, one past, the cache
    // claims): none for a claim of the account's own.
    let depth = devnet::checkpoint().max_fork_depth;
    for (total, claims) in few_passes.iter().chain(&many_passes).skip(2) {
        assert!((total - claims) as u64 <= 1 + (depth + 1 + fresh + 1) + 1, "{total} {claims}");
    }
}

#[test]
fn while_a_push_sends_a_pass_reads_a_trickle_and_goes_round() {
    let fresh = 12;
    let mut s = scene(0, fresh, 0, |_| {});
    let claims = s.claim_accounts();
    let idle = s.passes_of(1, false, &claims)[0];
    assert!(idle.1 as u64 >= fresh, "idle, a pass reads each claim in its window: {idle:?}");

    let mut s = scene(0, fresh, 0, |_| {});
    let mut seen = std::collections::BTreeSet::new();
    let mut per_pass = Vec::new();
    for _ in 0..4 {
        s.clock.set(s.clock.get() + 1000);
        let (_, errors) = s.m.tick_with(&mut s.d, true);
        assert!(errors.is_empty(), "{errors:?}");
        let reads: Vec<String> = s.counted.reads.borrow_mut().drain(..).collect();
        per_pass.push(reads.len());
        seen.extend(reads);
    }
    eprintln!("reads a pass while a push sends, {fresh} pending claims: {per_pass:?}; idle: {idle:?}");
    // The head, 4 claims, 4 index reads at most, and the head again for the
    // fork-bound check of the scan.
    assert!(per_pass.iter().all(|n| *n <= 1 + 4 + 4 + 1), "{per_pass:?}");
    assert!(per_pass.iter().all(|n| *n < idle.0), "{per_pass:?} against {idle:?}");
    // Each pass takes the claims read longest ago: in 3 passes, all 12.
    assert!(claims.iter().filter(|c| !seen.contains(*c)).count() <= 1, "the cache claim aside: all were read");
}

#[test]
fn the_pass_does_not_relay_or_finalize_while_a_push_sends_and_goes_on_from_the_tip_after() {
    // Auto relay on, a push running: the pass sends neither claims nor
    // finalizing; the push's claims stay in the duties; once the push has
    // ended, the pass claims what is missing from the tip.
    let mut s = scene(0, 3, 4, |c| c.auto_relay = true);
    s.clock.set(s.clock.get() + WINDOW + 1000);
    let sent = |s: &Scene| s.lez.s.borrow().log.len();
    let before = sent(&s);
    let (_, errors) = s.m.tick_with(&mut s.d, true);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(sent(&s), before, "no claim and no finalizing while the push sends: {:?}", s.lez.s.borrow().log);
    // The push ended: finalizes its claims (windows run), then claims the rest.
    let (_, errors) = s.m.tick_with(&mut s.d, false);
    assert!(errors.is_empty(), "{errors:?}");
    let log = s.lez.s.borrow().log.clone();
    assert!(log[before..].iter().any(|l| l == "FinalizeAll"), "{log:?}");
    assert!(log[before..].iter().any(|l| l == "ClaimHeaders"), "{log:?}");
    let node_top = s.node.count().unwrap() - 1;
    let claimed: Vec<u64> = s.d.state.own.iter().filter_map(|c| c.block.map(|b| b.0)).collect();
    assert_eq!(claimed.iter().max().copied(), Some(node_top), "{claimed:?} from the tip {}", s.tip);
}

/// LEZ whose wallet refuses a `FinalizeAll` of more than `cap` claims, as it
/// does one that would run out of cycles (nothing is sent), and counts the
/// claims of each `FinalizeAll` it is offered.
#[derive(Clone)]
struct CycleCap {
    inner: Counted,
    cap: Rc<Cell<usize>>,
    tries: Rc<RefCell<Vec<usize>>>,
}

impl Lez for CycleCap {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        if let Ok(AttestationMessage::FinalizeAll { ids, .. }) = borsh::from_slice(&message) {
            self.tries.borrow_mut().push(ids.len());
            if ids.len() > self.cap.get() {
                return Err("lez_core: not sent: send_generic_public_transaction: wallet FFI error 26".into());
            }
        }
        self.inner.send(accounts, root, signers, message, actor_programs)
    }

    fn account(&self, id: &str) -> Result<Value> {
        self.inner.account(id)
    }

    fn now_ms(&self) -> Result<u64> {
        self.inner.now_ms()
    }
}

#[test]
fn finalizing_goes_on_in_smaller_batches_when_the_wallet_refuses_for_cycles() {
    let batch = duties::FINALIZE_BATCH;
    let mut s = scene(0, 3 * batch as u64, 0, |c| c.auto_relay = true);
    s.clock.set(s.clock.get() + WINDOW + 1000);
    let cap = Rc::new(Cell::new(3));
    let tries = Rc::new(RefCell::new(Vec::new()));
    let m = MoneroAttestation {
        node: s.node.clone(),
        lez: CycleCap { inner: s.counted.clone(), cap: cap.clone(), tries: tries.clone() },
        config: s.m.config.clone(),
    };
    let finalize_alls = |s: &Scene| s.lez.s.borrow().log.iter().filter(|l| *l == "FinalizeAll").count();
    let total = s.d.state.own.len();
    assert!(total >= 3 * batch, "{total} claims");

    // A pass whose batch is refused sends it again, halved, in the same pass.
    let done = m.finalize_claims(&mut s.d).unwrap();
    let mut want = vec![batch];
    while *want.last().unwrap() > 3 {
        want.push(want.last().unwrap() / 2);
    }
    assert_eq!(*tries.borrow(), want, "the oldest claims, half as many each time");
    assert_eq!(done, *want.last().unwrap());
    assert_eq!(finalize_alls(&s), 1, "only the one that went through reached LEZ");
    assert_eq!(s.d.state.own.len(), total - done);
    assert!(s.d.state.finalize.json().is_null());

    // The next pass starts from the size that went through, doubled.
    tries.borrow_mut().clear();
    let start = (2 * done).min(batch);
    let done2 = m.finalize_claims(&mut s.d).unwrap();
    let mut want = vec![start];
    while *want.last().unwrap() > 3 {
        want.push(want.last().unwrap() / 2);
    }
    assert_eq!(*tries.borrow(), want);
    assert_eq!(done2, *want.last().unwrap());

    // The wallet takes any size: the batches grow back to the limit and the
    // backlog drains, the oldest first.
    cap.set(usize::MAX);
    tries.borrow_mut().clear();
    for _ in 0..4 * batch {
        if m.finalize_claims(&mut s.d).unwrap() == 0 {
            break;
        }
    }
    let sent = tries.borrow().clone();
    assert!(sent.iter().all(|n| *n <= batch), "{sent:?}");
    assert!(sent.windows(2).all(|w| w[1] <= (w[0] * 2).min(batch)), "a batch at most doubles: {sent:?}");
    assert!(sent.contains(&batch), "and grows back to the limit: {sent:?}");
    assert!(s.d.state.own.is_empty(), "{} claims left", s.d.state.own.len());
}

#[test]
fn finalizing_that_one_claim_cannot_do_is_the_error_and_the_status_says_so() {
    let mut s = scene(0, 2 * duties::FINALIZE_BATCH as u64, 0, |c| c.auto_relay = true);
    s.clock.set(s.clock.get() + WINDOW + 1000);
    let cap = Rc::new(Cell::new(0));
    let tries = Rc::new(RefCell::new(Vec::new()));
    let m = MoneroAttestation {
        node: s.node.clone(),
        lez: CycleCap { inner: s.counted.clone(), cap: cap.clone(), tries: tries.clone() },
        config: s.m.config.clone(),
    };
    let total = s.d.state.own.len();
    let e = m.finalize_claims(&mut s.d).unwrap_err();
    assert!(e.contains("wallet FFI error 26"), "{e}");
    assert_eq!(tries.borrow().last(), Some(&1), "down to one claim: {:?}", tries.borrow());
    assert_eq!(s.d.state.own.len(), total, "nothing was finalized");
    let v = s.d.state.finalize.json();
    assert_eq!((v["failures"].as_u64(), v["batch"].as_u64()), (Some(1), Some(1)));
    assert_eq!(v["error"], e);
    assert!(v["waiting"].as_u64().unwrap() >= 1);
    // A pass of the duties says it too, as its error, and tries one claim.
    tries.borrow_mut().clear();
    let (_, errors) = m.tick_with(&mut s.d, false);
    assert!(errors.iter().any(|e| e.starts_with("finalize: ") && e.contains("error 26")), "{errors:?}");
    assert_eq!(*tries.borrow(), [1]);
    assert_eq!(s.d.state.finalize.json()["failures"], 2);
    // One claim goes through: the failure is gone.
    cap.set(1);
    assert_eq!(m.finalize_claims(&mut s.d).unwrap(), 1);
    assert!(s.d.state.finalize.json().is_null());
    assert_eq!(s.d.state.own.len(), total - 1);
}

// The module is killed while a batch lands: LEZ has its claims, `duties.json` does not.

fn heights(d: &Duties) -> Vec<u64> {
    let mut h: Vec<u64> = d.state.own.iter().filter_map(|c| c.block.map(|b| b.0)).collect();
    h.sort();
    h
}

#[test]
fn a_push_goes_on_from_claims_that_landed_as_the_module_was_killed() {
    let mut s = scene(0, 2, 4, |c| c.batch = 2);
    let tip = s.tip;
    let saved = s.d.state.clone();
    s.m.push_headers(&mut s.d, tip + 4).unwrap();
    let landed = s.d.state.clone();
    s.d = Duties::view(saved);

    assert_eq!(s.m.push_headers(&mut s.d, tip + 6).unwrap(), (tip + 5, tip + 7));
    assert_eq!(heights(&s.d), (tip + 1..=tip + 6).collect::<Vec<_>>());
    assert!(landed.own.iter().all(|c| s.d.state.own.contains(c)), "as they were remembered: {:?}", s.d.state.own);
    let hs = s.m.headers(&ATT, tip + 1, tip + 6).unwrap();
    assert!(hs.iter().all(|h| h.claims.len() == 1), "{hs:?}");

    // They are finalized with the others, which frees the stake.
    s.clock.set(s.clock.get() + WINDOW + 1000);
    while s.m.finalize_claims(&mut s.d).unwrap() > 0 {}
    assert_eq!(s.lez.head().chain.tip.height, tip + 6);
    s.m.unstake().unwrap();
}

#[test]
fn a_push_goes_on_when_nothing_is_remembered() {
    let mut s = scene(0, 2, 2, |c| c.batch = 2);
    let (tip, known) = (s.tip, s.d.state.clone());
    s.d = Duties::load(None);
    assert_eq!(s.m.push_headers(&mut s.d, tip + 4).unwrap(), (tip + 3, tip + 5));
    assert_eq!(heights(&s.d), (tip + 1..=tip + 4).collect::<Vec<_>>());
    // The cache claim too: it is not made again.
    assert_eq!(s.d.state.caches, known.caches);
    assert!(known.own.iter().all(|c| s.d.state.own.contains(c)), "{:?}", s.d.state.own);
}

#[test]
fn a_cache_claim_that_landed_alone_is_used() {
    let mut s = scene(0, 0, 2, |c| c.batch = 2);
    let tip = s.tip;
    // Killed between the cache claim and the headers.
    let fails = Rc::new(Cell::new(true));
    let lez = FailsHeaders { inner: s.lez.clone(), fails: fails.clone() };
    let m = MoneroAttestation { node: s.node.clone(), lez, config: s.m.config.clone() };
    m.push_headers(&mut s.d, tip + 2).unwrap_err();
    assert_eq!(s.d.state.caches.len(), 1);
    fails.set(false);
    let mut d = Duties::load(None);
    assert_eq!(m.push_headers(&mut d, tip + 2).unwrap(), (tip + 1, tip + 3));
    assert_eq!(d.state.caches, s.d.state.caches);
}

/// LEZ that refuses `ClaimHeaders` while told to.
struct FailsHeaders {
    inner: FraudLez,
    fails: Rc<Cell<bool>>,
}

impl Lez for FailsHeaders {
    fn send(&self, a: Vec<String>, root: u64, s: Vec<bool>, message: Vec<u8>, p: Vec<String>) -> Result<Value> {
        if self.fails.get() && matches!(borsh::from_slice(&message), Ok(AttestationMessage::ClaimHeaders { .. })) {
            return Err("killed".into());
        }
        self.inner.send(a, root, s, message, p)
    }

    fn account(&self, id: &str) -> Result<Value> {
        self.inner.account(id)
    }

    fn now_ms(&self) -> Result<u64> {
        self.inner.now_ms()
    }
}

#[test]
fn the_first_pass_remembers_the_account_s_claims_and_no_one_else_s() {
    // Not relaying any more: the claims still have to be defended and finalized.
    let mut s = scene(0, 2, 1, |c| c.batch = 2);
    let known = s.d.state.own.clone();
    let other = [0x62; 32];
    s.lez.s.borrow_mut().balances.insert(other, 10 * STAKE);
    let theirs = MoneroAttestation {
        node: s.node.clone(),
        lez: s.lez.clone(),
        config: Config { account: hex::encode(other), ..s.m.config.clone() },
    };
    theirs.stake().unwrap();
    theirs.push_headers(&mut Duties::load(None), s.tip + 3).unwrap();

    s.d = Duties::load(None);
    let (_, errors) = s.m.tick(&mut s.d);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(s.d.state.own.len(), known.len());
    assert!(known.iter().all(|c| s.d.state.own.contains(c)), "{:?}", s.d.state.own);
}
