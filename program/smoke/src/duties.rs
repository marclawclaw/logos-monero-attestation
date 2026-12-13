//! The module's duties on a `FraudProof` attestation, in process: two
//! `monero_attestation_module` instances (`MoneroAttestation` over LEZ's
//! state machine and a devnet node, real RandomX at difficulty 1) and
//! parties driven by hand.
//!
//! 1. Relayer R (a module, `autoRelay`) stakes, claims its seed's cache and
//!    the node's headers in a batch, and later finalizes them.
//! 2. Forger F claims a sibling of R's first header with a forged RandomX
//!    hash, and a child of it with a true one (valid proof of work, off the
//!    node's chain).
//! 3. Watcher W (a module, `autoWatch`) finds both: the first
//!    challengeable (`invalid_pow`), the second not (`not_on_main_chain`).
//!    It refuses to challenge R's true claim. A person challenges F's claim
//!    through it; it plays every round (its state reloaded from disk
//!    midway, as after a restart). F answers with its forged story until its
//!    own last step convicts it: F is slashed, W paid its bond and half the
//!    stake, half burnt (the sink admitted by the program itself). A second
//!    challenger Y, on the same claim, takes its bond back by
//!    `CloseDispute`.
//! 4. Challenger X wrongly challenges R's true claim, steering to a true
//!    step: R defends on its own and takes X's bond.
//! 5. Forger G claims another forged header and never answers W's
//!    challenge: W wins by `Timeout`.
//! 6. R finalizes its claims (`FinalizeAll`), the second batch it claimed
//!    meanwhile included.
//!
//! Every transaction is checked against LEZ's testnet limits: 10M cycles
//! (`max_gas_exec`) and 1 MB (`max_gas_stor`).

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use anyhow::{anyhow, bail, ensure, Result};
use lee::{
    signature::{public_account_id, PublicAccountSecret},
    AccountId, Actor, Authority,
};
use lee_core::{native_token::NATIVE_TOKEN_PROGRAM_ID, program::PROGRAM_LOADER_ACCOUNT_ID};
use monero_attestation_module::{
    duties::{Duties, DutyEvent, Outcome, Reason, Role},
    program_check, Block, Config, Lez, MoneroAttestation, Node,
};
use monero_attestation_types::{
    burn_account,
    devnet::{self, Relay},
    AttestationMessage, Checkpoint, ClaimId, DisputeId, HeaderWork, Party, PowMode, Settlement, StakeStatus,
};
use monero_lightclient::{block::hash_block, fraud::Dispute, Hash};
use monero_randomx::{fraud::RandomX, prover::Run};
use program_loader_core::LoaderEntry;
use serde_json::{json, Value};

use crate::{
    fraud::{checkpoint, next_seed, params, STAKE},
    local::{Local, Row},
};

/// The challenge window, in LEZ milliseconds.
const WINDOW: u64 = 60_000;
/// The response window.
const RESPONSE: u64 = 30_000;
/// The challenger's bond (`fraud::params`).
const BOND: u128 = 50_000;
/// The burnt share of a slashed stake (`fraud::params`: half).
const BURNT: u128 = STAKE / 2;
/// LEZ testnet's caps: cycles and bytes a transaction may use.
const MAX_GAS_EXEC: u64 = 10_000_000;
const MAX_GAS_STOR: u64 = 1_000_000;

type Shared = Rc<RefCell<Local>>;

/// The module's view of LEZ: the in-process state.
struct LocalLez {
    s: Shared,
    who: &'static str,
    key: PublicAccountSecret,
}

impl Lez for LocalLez {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> monero_attestation_module::Result<Value> {
        assert_eq!(root, 0);
        let id = |h: &str| -> monero_attestation_module::Result<AccountId> {
            Ok(AccountId::new(monero_attestation_module::hash(h)?))
        };
        let mut actors = Vec::new();
        for ((a, p), sign) in accounts.iter().zip(&actor_programs).zip(&signers) {
            let auth = if *sign { Authority::Signer } else { Authority::None };
            actors.push((Actor::new(id(a)?, id(p)?), auth));
        }
        let me = public_account_id(&self.key);
        let signs = actors.iter().any(|(a, auth)| *auth == Authority::Signer && a.account_id == me);
        let m: AttestationMessage = borsh::from_slice(&message).map_err(|e| e.to_string())?;
        let what = format!("{}: {}", self.who, name(&m));
        let records = m.declared_records().len();
        let keys: Vec<&PublicAccountSecret> = if signs { vec![&self.key] } else { Vec::new() };
        match self.s.borrow_mut().try_send(&what, &m, actors, &keys, Vec::new(), records) {
            Ok(Ok(_)) => Ok(json!({ "success": true })),
            Ok(Err(e)) => Err(format!("{what}: reverted: {e}")),
            Err(e) => Err(format!("{what}: {e}")),
        }
    }

    fn account(&self, id: &str) -> monero_attestation_module::Result<Value> {
        let s = self.s.borrow();
        let account = AccountId::new(monero_attestation_module::hash(id)?);
        let a = s.state.get_account_by_id(account);
        let states: Vec<Value> = [s.att, NATIVE_TOKEN_PROGRAM_ID, PROGRAM_LOADER_ACCOUNT_ID]
            .iter()
            .map(|p| json!({ "program": hex::encode(p.value()), "data": hex::encode(a.data.actor_state(*p)) }))
            .collect();
        Ok(json!({ "nonce": a.nonce.0.to_string(), "actor_states": states }))
    }

    fn now_ms(&self) -> monero_attestation_module::Result<u64> {
        Ok(self.s.borrow().time)
    }
}

/// A message's name.
fn name(m: &AttestationMessage) -> String {
    let d = format!("{m:?}");
    d.split([' ', '{', '(']).next().unwrap_or("?").to_string()
}

/// The node: the devnet chain's main chain, and the checkpoint's seeds.
struct DevNode {
    relay: Rc<RefCell<Relay>>,
    seeds: Vec<(u64, Hash)>,
}

impl Node for DevNode {
    fn json_rpc(&self, method: &str, _: Value) -> monero_attestation_module::Result<Value> {
        Err(format!("devnet node: no {method}"))
    }

    fn endpoint(&self, path: &str, _: Value) -> monero_attestation_module::Result<Value> {
        Err(format!("devnet node: no {path}"))
    }

    fn count(&self) -> monero_attestation_module::Result<u64> {
        Ok(self.relay.borrow().chain.tip().height + 1)
    }

    fn block(&self, height: u64) -> monero_attestation_module::Result<Block> {
        let r = self.relay.borrow();
        let hash = *r.chain.main_hash(height).ok_or("no such block")?;
        let (header, leaves) = r.block(&hash).ok_or("a checkpoint block: no header")?;
        Ok(Block { height, hash, header: header.to_vec(), tx_hashes: leaves.to_vec() })
    }

    fn hash_at(&self, height: u64) -> monero_attestation_module::Result<Hash> {
        if let Some(h) = self.relay.borrow().chain.main_hash(height) {
            return Ok(*h);
        }
        self.seeds.iter().find(|(h, _)| *h == height).map(|s| s.1).ok_or_else(|| format!("no block {height}"))
    }
}

type Module = MoneroAttestation<DevNode, LocalLez>;

/// A party moving by hand: its key, and its run of a claim (the truth up
/// to `forge_from`, forged roots after).
struct Hand {
    key: PublicAccountSecret,
    run: Option<Run>,
    forge_from: u64,
    /// The step a challenger steers to.
    target: u64,
}

impl Hand {
    fn id(&self) -> AccountId {
        public_account_id(&self.key)
    }

    fn root_at(&mut self, p: u64) -> Hash {
        if p >= self.forge_from {
            let mut r = [0xf0; 32];
            r[..8].copy_from_slice(&p.to_le_bytes());
            r
        } else {
            self.run.as_mut().expect("a run").root_at(p)
        }
    }
}

fn dispute(s: &Shared, id: &DisputeId) -> Result<Option<Dispute>> {
    Ok(s.borrow().dry(|a| a.fraud().dispute(id).cloned())?.0)
}

/// The claimant's move by hand, if due: bisect from its story, or give
/// the last step's (true) witness.
fn claimant_move(s: &Shared, who: &str, hand: &mut Hand, id: &DisputeId, split: u32) -> Result<bool> {
    let Some(d) = dispute(s, id)? else { return Ok(false) };
    if d.turn != Party::Claimant {
        return Ok(false);
    }
    let me = hand.id().into_value();
    let now = s.borrow().time;
    if d.hi - d.lo >= 2 {
        let parts = d.parts(split);
        let points = d.points(parts);
        let roots: Vec<Hash> = points[1..parts as usize].iter().map(|&p| hand.root_at(p)).collect();
        let (out, claims) = s.borrow().dry(|a| a.bisect(&me, id, roots.clone(), now))?;
        out.map_err(|e| anyhow!("{who} bisect: {e:?}"))?;
        let m = AttestationMessage::Bisect { caller: me, now, dispute: *id, roots, claims };
        s.borrow_mut().fraud(&format!("{who}: Bisect"), &m, Some(&hand.key), None, &[])?;
    } else {
        let witness = hand.run.as_mut().expect("a run").witness_at(d.lo);
        let (out, claims) = s.borrow().dry(|a| a.one_step(&me, id, &witness, &RandomX, now))?;
        let paid = out.map_err(|e| anyhow!("{who} one-step: {e:?}"))?;
        let m = AttestationMessage::OneStep { caller: me, now, dispute: *id, witness, claims };
        send_paying(s, &format!("{who}: OneStep"), &m, Some(&hand.key), &paid)?;
    }
    Ok(true)
}

/// The challenger's move by hand, if due: the part holding its target.
fn challenger_move(s: &Shared, who: &str, hand: &Hand, id: &DisputeId, split: u32) -> Result<bool> {
    let Some(d) = dispute(s, id)? else { return Ok(false) };
    if d.turn != Party::Challenger {
        return Ok(false);
    }
    let parts = d.parts(split);
    let points = d.points(parts);
    let t = hand.target.clamp(d.lo, d.hi - 1);
    let index = (0..parts).find(|&j| points[j as usize] <= t && t < points[j as usize + 1]).expect("in range");
    let me = hand.id().into_value();
    let now = s.borrow().time;
    let (out, claims) = s.borrow().dry(|a| a.choose(&me, id, index, now))?;
    out.map_err(|e| anyhow!("{who} choose: {e:?}"))?;
    let m = AttestationMessage::Choose { caller: me, now, dispute: *id, index, claims };
    s.borrow_mut().fraud(&format!("{who}: Choose"), &m, Some(&hand.key), None, &[])?;
    Ok(true)
}

/// Send `m`, declaring the payees and burn sink of `paid`.
fn send_paying(
    s: &Shared,
    what: &str,
    m: &AttestationMessage,
    signer: Option<&PublicAccountSecret>,
    paid: &Settlement,
) -> Result<()> {
    let payees: Vec<AccountId> = paid.payouts.iter().map(|p| AccountId::new(p.to)).collect();
    let mut local = s.borrow_mut();
    let mut actors = local.fraud_actors(m, signer.map(public_account_id), None, &payees);
    if paid.burnt > 0 {
        let sink = AccountId::new(burn_account(local.att.value()));
        actors.push((Actor::new(sink, local.att), Authority::None));
        actors.push((Actor::native_balance(sink), Authority::None));
    }
    let records = m.declared_records().len();
    let keys: Vec<&PublicAccountSecret> = signer.into_iter().collect();
    local.send(what, m, actors, &keys, Vec::new(), records)?;
    Ok(())
}

/// A party challenges `claim` by hand, on its bond.
fn challenge(s: &Shared, who: &str, key: &PublicAccountSecret, claim: &ClaimId) -> Result<DisputeId> {
    let me = public_account_id(key);
    let now = s.borrow().time;
    let (out, claims) = s.borrow().dry(|a| a.challenge(&me.into_value(), claim, &RandomX, now))?;
    let id = out.map_err(|e| anyhow!("{who} challenge: {e:?}"))?;
    let m = AttestationMessage::Challenge { challenger: me.into_value(), now, claim: *claim, claims };
    s.borrow_mut().fraud(&format!("{who}: Challenge"), &m, Some(key), Some(me), &[])?;
    Ok(id)
}

/// A forger's header claim by hand.
fn forge(s: &Shared, who: &str, key: &PublicAccountSecret, h: &devnet::Header, work: HeaderWork) -> Result<ClaimId> {
    s.borrow_mut().claim_header(&format!("{who}: ClaimHeader"), key, h, &work)
}

fn stake(s: &Shared, who: &str, key: &PublicAccountSecret) -> Result<()> {
    let me = public_account_id(key);
    let now = s.borrow().time;
    let (out, claims) = s.borrow().dry(|a| a.stake(&me.into_value(), now))?;
    out.map_err(|e| anyhow!("{who} stake: {e:?}"))?;
    let m = AttestationMessage::Stake { relayer: me.into_value(), now, claims };
    s.borrow_mut().fraud(&format!("{who}: Stake"), &m, Some(key), Some(me), &[])?;
    Ok(())
}

fn tick(m: &Module, d: &mut Duties) -> Result<Vec<DutyEvent>> {
    let (events, errors) = m.tick(d);
    ensure!(errors.is_empty(), "{}: {errors:?}", m.lez.who);
    Ok(events)
}

fn blob(h: &devnet::Header) -> Result<Vec<u8>> {
    Ok(hash_block(&h.header, &h.tx_root, h.tx_count).map_err(|e| anyhow!("{e:?}"))?.pow_blob)
}

/// The duties scenario. Returns its measurements.
pub(crate) fn run(elf: &[u8]) -> Result<Vec<Row>> {
    let key = |b: u8| PublicAccountSecret::new([b; 32]);
    let (rk, wk, fk, xk, yk, gk) = (key(0x61), key(0x62), key(0x63), key(0x64), key(0x65), key(0x66));
    let funded: Vec<(AccountId, u128)> =
        [&rk, &wk, &fk, &xk, &yk, &gk].iter().map(|k| (public_account_id(k), 10 * STAKE)).collect();
    let n = monero_lightclient::difficulty::DIFFICULTY_BLOCKS_COUNT as u64;
    let cp: Checkpoint = checkpoint(devnet::START);
    let tip_time = (devnet::START + (n - 1) * devnet::BLOCK_TIME) * 1000;
    let s: Shared = Rc::new(RefCell::new(Local::new(elf, &funded, tip_time + 1000)?));
    let p = params(WINDOW, RESPONSE);
    s.borrow_mut().initialize(&cp, PowMode::FraudProof(p))?;
    let att = s.borrow().att;
    let image_id = program_header(&s, att)?;
    let node = Rc::new(RefCell::new(Relay::at(&cp)));
    let tip = node.borrow().last;
    let seeds: Vec<(u64, Hash)> =
        cp.seeds.iter().copied().chain(cp.entries.iter().map(|e| (e.height, e.hash))).collect();
    let dir = std::env::temp_dir().join(format!("attestation-duties-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let module = |who: &'static str, k: &PublicAccountSecret, relay: bool, watch: bool| -> Module {
        MoneroAttestation {
            node: DevNode { relay: node.clone(), seeds: seeds.clone() },
            lez: LocalLez { s: s.clone(), who, key: k.clone() },
            config: Config {
                network: "mainnet".into(),
                account: hex::encode(public_account_id(k).value()),
                attestation: hex::encode(att.value()),
                auto_relay: relay,
                auto_watch: watch,
                // The smoke answers disputes on its own, as before autoDefend.
                auto_defend: true,
                batch: 4,
                // The guest built here, not the reviewed (Docker) build the
                // module ships with: a devnet's own build.
                expected_image_id: hex::encode(image_id),
                ..Config::default()
            },
        }
    };
    let r = module("R", &rk, true, false);
    let w = module("W", &wk, false, true);
    // The module's program check, on the loader's real header.
    let c = program_check::check(&w.lez, att.value(), &w.config).map_err(|e| anyhow!(e))?;
    ensure!(c.ok && c.immutable == Some(true) && c.expected_from == "override", "program check: {c:?}");
    let shipped = Config { expected_image_id: String::new(), ..w.config.clone() };
    let c = program_check::check(&w.lez, att.value(), &shipped).map_err(|e| anyhow!(e))?;
    ensure!(c.ok == (c.expected == hex::encode(image_id)), "program check against the shipped build: {c:?}");
    println!(
        "program check: {} immutable, image id {}; the shipped build's {} ({})",
        hex::encode(att.value()),
        hex::encode(image_id),
        c.expected,
        if c.ok { "the same" } else { "another build: this guest is not the reviewed one" }
    );
    let mut rd = Duties::load(Some(dir.join("r.json")));
    let w_path = dir.join("w.json");
    let mut wd = Duties::load(Some(w_path.clone()));
    let bal = |k: &PublicAccountSecret| s.borrow().balance(public_account_id(k));
    let before: BTreeMap<u8, u128> =
        [(0x61, &rk), (0x62, &wk), (0x64, &xk)].iter().map(|(b, k)| (*b, bal(k).unwrap())).collect();

    // 1. R stakes and relays: its seed's cache, then the node's headers.
    ensure!(r.stake().map_err(|e| anyhow!(e))? == STAKE);
    stake(&s, "F", &fk)?;
    stake(&s, "G", &gk)?;
    for _ in 0..6 {
        node.borrow_mut().next(&[]);
    }
    s.borrow_mut().time += 6 * devnet::BLOCK_TIME * 1000;
    tick(&r, &mut rd)?;
    ensure!(rd.state.own.len() == 5, "R's cache claim and 4 headers: {:?}", rd.state.own);
    let r_first = rd.state.own.iter().find(|c| c.block.is_some_and(|b| b.0 == tip_height(&cp) + 1)).unwrap().id;
    let cache = rd.state.caches[0].2;

    // 2. F forges a sibling of R's first header, and a child of it with a
    // true hash.
    let seed = monero_attestation_module::duties::seed(&next_seed(&cp)?).map_err(|e| anyhow!(e))?;
    let mut fork = Relay::at(&cp);
    let l1 = fork.next_on(tip, &[[0xf0; 32]]);
    let (true_r, steps) = monero_attestation_module::duties::true_hash(&seed, &blob(&l1)?);
    let forged = forge(&s, "F", &fk, &l1, HeaderWork { r: [0; 32], steps, cache, parent: None })?;
    let l2 = fork.next(&[]);
    let (r2, steps2) = monero_attestation_module::duties::true_hash(&seed, &blob(&l2)?);
    let child = forge(&s, "F", &fk, &l2, HeaderWork { r: r2, steps: steps2, cache, parent: Some(forged) })?;
    ensure!(true_r != [0; 32]);

    // 3. W finds both; a person challenges the forged one through it.
    let (found, events) = w.watch(&mut wd).map_err(|e| anyhow!(e))?;
    let reasons: Vec<(ClaimId, Reason, bool)> = found.iter().map(|f| (f.claim, f.reason, f.target.is_some())).collect();
    println!("W found: {reasons:?}");
    ensure!(reasons.contains(&(forged, Reason::InvalidPow, true)), "{reasons:?}");
    ensure!(reasons.contains(&(child, Reason::NotOnMainChain, false)), "{reasons:?}");
    ensure!(events.iter().filter(|e| matches!(e, DutyEvent::FraudDetected(_))).count() == 2);
    ensure!(w.watch(&mut wd).map_err(|e| anyhow!(e))?.1.is_empty(), "announced once");
    let refused = w.challenge(&mut wd, &att.into_value(), &r_first);
    ensure!(refused.as_ref().is_err_and(|e| e.contains("true")), "{refused:?}");
    let refused = w.challenge(&mut wd, &att.into_value(), &child);
    ensure!(refused.as_ref().is_err_and(|e| e.contains("valid")), "{refused:?}");
    w.challenge(&mut wd, &att.into_value(), &forged).map_err(|e| anyhow!(e))?;
    let w_dispute = (forged, public_account_id(&wk).into_value());
    let y_dispute = challenge(&s, "Y", &yk, &forged)?;

    // 4. X wrongly challenges R's true claim, steering to step 1000.
    let x_dispute = challenge(&s, "X", &xk, &r_first)?;
    let mut f_hand = Hand {
        key: fk.clone(),
        run: Some(Run::hash(seed.sealed.clone(), &blob(&l1)?)),
        forge_from: steps - 100,
        target: 0,
    };
    let x_hand = Hand { key: xk.clone(), run: None, forge_from: u64::MAX, target: 1000 };

    let mut rounds = 0;
    loop {
        rounds += 1;
        ensure!(rounds < 40, "the disputes did not end");
        s.borrow_mut().time += 1000;
        // F answers W only: Y's dispute waits, to close with the claim.
        let mut moved = claimant_move(&s, "F", &mut f_hand, &w_dispute, p.split)?;
        moved |= challenger_move(&s, "X", &x_hand, &x_dispute, p.split)?;
        let r_events = tick(&r, &mut rd)?;
        if rounds == 3 {
            // W's node restarts: its duties come back from disk.
            wd = Duties::load(Some(w_path.clone()));
        }
        let w_events = tick(&w, &mut wd)?;
        for e in r_events.iter().chain(&w_events) {
            if let DutyEvent::DisputeChanged(v) = e {
                println!("dispute_changed: {} {} {}", v["role"], v["outcome"], v["note"]);
            }
        }
        let open_w = dispute(&s, &w_dispute)?.is_some();
        let open_x = dispute(&s, &x_dispute)?.is_some();
        if !open_w && !open_x {
            break;
        }
        ensure!(moved || !r_events.is_empty() || !w_events.is_empty(), "no one moved");
    }
    let st = w.dispute_status(&wd, &att.into_value(), &forged).map_err(|e| anyhow!(e))?;
    println!("W's dispute: {st}");
    ensure!(st["outcome"] == json!(Outcome::Won), "{st}");
    let x_entry = rd.state.disputes.iter().find(|d| d.challenger == public_account_id(&xk).into_value()).unwrap();
    ensure!(x_entry.role == Role::Claimant && x_entry.outcome == Outcome::Won, "{x_entry:?}");
    let (f_stake, _) = s.borrow().dry(|a| a.fraud().stake(&public_account_id(&fk).into_value()).copied())?;
    ensure!(f_stake.is_some_and(|st| st.status == StakeStatus::Slashed), "F slashed");
    let sink = AccountId::new(burn_account(att.value()));
    ensure!(s.borrow().balance(sink)? == BURNT, "half of F's stake burnt");
    // Y takes its bond back.
    let (out, claims) = s.borrow().dry(|a| a.close_dispute(&y_dispute))?;
    let paid = out.map_err(|e| anyhow!("close: {e:?}"))?;
    send_paying(&s, "Y: CloseDispute", &AttestationMessage::CloseDispute { dispute: y_dispute, claims }, None, &paid)?;
    // F's child claim is dropped.
    let (out, claims) = s.borrow().dry(|a| a.drop_claim(&child))?;
    out.map_err(|e| anyhow!("drop: {e:?}"))?;
    s.borrow_mut().fraud("DropClaim", &AttestationMessage::DropClaim { claim: child, claims }, None, None, &[])?;

    // 5. G forges another sibling and never answers: W wins by Timeout.
    let g1 = fork.next_on(tip, &[[0xf1; 32]]);
    let (_, g_steps) = monero_attestation_module::duties::true_hash(&seed, &blob(&g1)?);
    let g_claim = forge(&s, "G", &gk, &g1, HeaderWork { r: [1; 32], steps: g_steps, cache, parent: None })?;
    let (found, _) = w.watch(&mut wd).map_err(|e| anyhow!(e))?;
    ensure!(found.iter().any(|f| f.claim == g_claim && f.reason == Reason::InvalidPow));
    w.challenge(&mut wd, &att.into_value(), &g_claim).map_err(|e| anyhow!(e))?;
    s.borrow_mut().time += RESPONSE + 1000;
    tick(&w, &mut wd)?;
    tick(&w, &mut wd)?;
    let st = w.dispute_status(&wd, &att.into_value(), &g_claim).map_err(|e| anyhow!(e))?;
    ensure!(st["outcome"] == json!(Outcome::Won), "{st}");

    // 6. R finalizes its claims, both batches.
    s.borrow_mut().time += 2 * WINDOW;
    tick(&r, &mut rd)?;
    tick(&r, &mut rd)?;
    let tip_now = s.borrow().head()?.chain.tip.height;
    ensure!(tip_now == tip_height(&cp) + 6, "R's two batches final: tip {tip_now}");
    ensure!(rd.state.own.is_empty(), "nothing pending: {:?}", rd.state.own);
    ensure!(w.watch(&mut wd).map_err(|e| anyhow!(e))?.0.is_empty(), "nothing suspicious left");

    // Balances: X's bond went to R; W got F's bond-less stake share and G's,
    // its bonds back.
    let after = |k: &PublicAccountSecret| bal(k).unwrap();
    ensure!(after(&rk) == before[&0x61] - STAKE + BOND, "R: staked, and X's bond");
    ensure!(after(&xk) == before[&0x64] - BOND, "X lost its bond");
    ensure!(after(&wk) == before[&0x62] + 2 * (STAKE - BURNT), "W: two slashed stakes' shares");

    let rows = std::mem::take(&mut s.borrow_mut().rows);
    for row in &rows {
        ensure!(row.cycles < MAX_GAS_EXEC, "{}: {} cycles", row.what, row.cycles);
        ensure!(row.bytes < MAX_GAS_STOR, "{}: {} bytes", row.what, row.bytes);
    }
    let _ = std::fs::remove_dir_all(&dir);
    if rows.is_empty() {
        bail!("no rows");
    }
    Ok(rows)
}

fn tip_height(cp: &Checkpoint) -> u64 {
    cp.entries.last().expect("a checkpoint").height
}

/// The image id the loader holds for `program`, decoded both with LEZ's
/// loader types and with `monero_attestation_types::loader`, which must
/// agree; the program must be immutable.
fn program_header(s: &Shared, program: AccountId) -> Result<Hash> {
    let s = s.borrow();
    let data = s.state.get_account_by_id(program).data.actor_state(PROGRAM_LOADER_ACCOUNT_ID).to_vec();
    let LoaderEntry::Header(lez) = borsh::from_slice::<LoaderEntry>(&data)? else { bail!("not a program header") };
    let ours = monero_attestation_types::loader::program_header(&data).ok_or(anyhow!("loader: no header"))?;
    ensure!(
        ours.image_id == lez.image_id && ours.immutable == lez.immutable,
        "the loader header decodes differently: {ours:?}"
    );
    ensure!(ours.immutable, "the attestation is deployed mutable");
    Ok(ours.image_id_bytes())
}
