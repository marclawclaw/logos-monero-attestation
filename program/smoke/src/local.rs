//! `attestation_smoke local <attestation.bin>`: the attestation's messages
//! run in process on LEZ v0.4.1's state machine (`lee`), with no sequencer:
//! the guest runs in RISC Zero's executor exactly as the sequencer runs it,
//! each record's `Apply` a run of its own, and each transaction's cycles
//! are what the sequencer charges as execution gas.
//!
//! It drives a `FraudProof` attestation through a relayer's ordinary day,
//! with no disputes (the smoke runs on a sequencer play those), and an
//! `Unchecked` one through submits and reads, checking each result, and
//! prints a table of each message's cycles, transaction bytes and fee at
//! the floor (8 per cycle and per byte). CI runs it.
//!
//! ```text
//! attestation_smoke local <attestation.bin>
//! ```

use std::{borrow::Cow, collections::BTreeMap};

use anyhow::{anyhow, bail, Context as _, Result};
use common::transaction::LeeTransaction;
use lee::{
    program::{Program, DEFAULT_PUBLIC_CYCLE_BUDGET},
    public_transaction::{Message as TxMessage, WitnessSet},
    signature::{initial_key, public_account_id, PublicAccountSecret, Signer},
    Account, AccountId, Actor, Authority, FeeDeclaration, GenesisBuilder, PublicAccountEvidence, PublicTransaction,
    V03State, ValidatedStateDiff,
};
use lee_core::{
    native_token::{decode_balance, NATIVE_TOKEN_PROGRAM_ID},
    program::PdaSeed,
    signing_key::KeyType,
};
use monero_attestation_types::{
    self as attestation,
    devnet::{self, Header, Relay},
    expect_at_least, record_account, state_account, state_seed, Attestation, AttestationClaims, AttestationHead,
    AttestationMessage, CacheWork, Checkpoint, ClaimId, ClaimedHeader, Finalized, HeaderFinalized, HeaderWork, PowMode,
    HEADER_FINALIZED,
};
use monero_lightclient::{
    block::hash_block,
    chain::ChainView,
    difficulty::DIFFICULTY_BLOCKS_COUNT,
    fraud::{claim_id, CacheCommit, Work},
    store::RunError,
};
use monero_randomx::{fraud::RandomX, prover::Run};

use crate::fraud::{checkpoint, next_seed, params, STAKE};

/// The floor of both base fees.
const FLOOR: u64 = 8;
/// The challenge window of the run's attestation, in LEZ milliseconds.
const WINDOW: u64 = 60_000;

/// One transaction's measurements.
pub(crate) struct Row {
    pub(crate) what: String,
    pub(crate) cycles: u64,
    pub(crate) bytes: u64,
    pub(crate) records: usize,
}

/// A LEZ state in process, the attestation deployed on it.
pub(crate) struct Local {
    pub(crate) state: V03State,
    pub(crate) att: AccountId,
    payer: PublicAccountSecret,
    block: u64,
    /// The block timestamp (LEZ milliseconds) of the next transaction.
    pub(crate) time: u64,
    pub(crate) rows: Vec<Row>,
    /// `HeaderFinalized` events seen, each checked against the relayer's
    /// stake.
    finalized_events: usize,
}

pub fn run(args: &[String]) -> Result<()> {
    let [att_bin] = args else { bail!("usage: attestation_smoke local <attestation.bin>") };
    let elf = std::fs::read(att_bin).context("attestation binary")?;
    let mut rows = fraud_day(&elf)?;
    rows.extend(unchecked(&elf)?);
    table(&rows);
    Ok(())
}

/// The duties scenario (`crate::duties`).
pub fn run_duties(args: &[String]) -> Result<()> {
    let [att_bin] = args else { bail!("usage: attestation_smoke duties <attestation.bin>") };
    let elf = std::fs::read(att_bin).context("attestation binary")?;
    let rows = crate::duties::run(&elf)?;
    table(&rows);
    Ok(())
}

/// Print measurements as a Markdown table.
pub(crate) fn table(rows: &[Row]) {
    println!("\n| Message | Records | Cycles | Bytes | Fee at the floor |\n| --- | ---: | ---: | ---: | ---: |");
    for r in rows {
        let fee = FLOOR * (r.cycles + r.bytes);
        println!(
            "| {} | {} | {:.3}M | {:.1} KB | {:.2}M |",
            r.what,
            r.records,
            r.cycles as f64 / 1e6,
            r.bytes as f64 / 1e3,
            fee as f64 / 1e6
        );
    }
}

/// A `FraudProof` attestation: a relayer stakes, names whom it relays
/// for, claims the cache and headers (singly, on a final parent and on a
/// pending one, and in batches), finalizes them (singly and in batches),
/// and a program reads a transaction: exactly, and at least, the latter
/// after another header landed.
fn fraud_day(elf: &[u8]) -> Result<Vec<Row>> {
    let relayer = PublicAccountSecret::new([0x52; 32]);
    let r = public_account_id(&relayer);
    let bridge = [0xb7; 32];
    let n = DIFFICULTY_BLOCKS_COUNT as u64;
    let cp = checkpoint(devnet::START);
    let tip_time = (devnet::START + (n - 1) * devnet::BLOCK_TIME) * 1000;
    let mut s = Local::new(elf, &[(r, 10 * STAKE)], tip_time + 1000)?;
    let pow = PowMode::FraudProof(params(WINDOW, WINDOW));
    s.initialize(&cp, pow)?;

    let now = s.time;
    let (out, claims) = s.dry(|a| a.stake(&r.into_value(), now))?;
    assert_eq!(out, Ok(STAKE));
    let m = AttestationMessage::Stake { relayer: r.into_value(), now, claims };
    s.fraud("Stake", &m, Some(&relayer), Some(r), &[])?;
    let vault = AccountId::new(state_account(s.att.value()));
    assert_eq!((s.balance(r)?, s.balance(vault)?), (9 * STAKE, STAKE), "the stake moved to the vault");
    let (out, claims) = s.dry(|a| a.set_acts_for(&r.into_value(), Some(bridge)))?;
    out?;
    let m = AttestationMessage::SetActsFor { relayer: r.into_value(), acts_for: Some(bridge), claims };
    s.fraud("SetActsFor", &m, Some(&relayer), None, &[])?;

    // The cache of the next block's seed.
    let key = next_seed(&cp)?;
    let mut cache_run = Run::cache(&key).ok_or(anyhow!("cache"))?;
    let steps = cache_run.run_to_end();
    let (root, programs_hash) = cache_run.cache_commit().ok_or(anyhow!("cache commit"))?;
    let programs = borsh::to_vec(&cache_run.state().superscalar)?;
    drop(cache_run);
    let work = CacheWork { key, commit: CacheCommit { root, programs: programs_hash }, steps };
    let now = s.time;
    let (cache, claims) = s.dry(|a| a.claim_cache(&r.into_value(), &work, &programs, &RandomX, now))?;
    let cache = cache?;
    let m = AttestationMessage::ClaimCache { claimant: r.into_value(), now, work, programs, claims };
    s.fraud("Cache claim with the programs", &m, Some(&relayer), None, &[])?;

    // Headers at difficulty 1: any `R` meets it. Claimed a block apart, as
    // a relayer follows the chain.
    let mut relay = Relay::at(&cp);
    let work = |parent| HeaderWork { r: [0; 32], steps: 4_000_000, cache, parent };
    let h1 = relay.next(&[]);
    s.time += devnet::BLOCK_TIME * 1000;
    let c1 = s.claim_header("Header claim (parent final)", &relayer, &h1, &work(None))?;
    let h2 = relay.next(&[]);
    s.time += devnet::BLOCK_TIME * 1000;
    let c2 = s.claim_header("Header claim (parent pending)", &relayer, &h2, &work(Some(c1)))?;
    s.time += WINDOW;
    s.finalize("Finalize a cache claim", cache)?;
    s.finalize("Finalize a header (parent final)", c1)?;
    s.finalize("Finalize a header (the next)", c2)?;
    assert_eq!(s.head()?.chain.tip.hash, relay.last, "both headers final");

    // Batches: four on the tip, then eight on them, all pending.
    let mut parent = None;
    let mut batches = Vec::new();
    for size in [4, 8] {
        let mut headers = Vec::new();
        for _ in 0..size {
            let h = relay.next(&[]);
            let w = work(parent);
            let block = hash_block(&h.header, &h.tx_root, h.tx_count).map_err(|e| anyhow!("{e:?}"))?.hash;
            let claimed = Work::Header { block, parent: w.parent, cache: w.cache, r: w.r };
            parent = Some(claim_id(&r.into_value(), &claimed, w.steps));
            headers.push(ClaimedHeader { header: h.header, tx_root: h.tx_root, tx_count: h.tx_count, work: w });
        }
        s.time += devnet::BLOCK_TIME * 1000;
        let what = format!("ClaimHeaders, {size} headers (parent {})", if size == 4 { "final" } else { "pending" });
        batches.push(s.claim_headers(&what, &relayer, headers)?);
    }
    assert_eq!(batches[1].last(), parent.as_ref());
    s.time += WINDOW;
    for ids in &batches {
        let done = s.finalize_all(&format!("FinalizeAll, {} headers", ids.len()), ids)?;
        assert_eq!(done, ids.len());
    }
    assert_eq!(s.head()?.chain.tip.hash, relay.last, "the batches final");

    // A transaction in a header claimed and finalized singly.
    let tx = [0x42; 32];
    let h = relay.next(&[tx]);
    s.time += devnet::BLOCK_TIME * 1000;
    let c = s.claim_header("Header claim (parent final, again)", &relayer, &h, &work(None))?;
    s.time += WINDOW;
    s.finalize("Finalize it", c)?;

    // Read it exactly, and at least; another header lands; only the
    // latter still holds.
    let (exact, at_least) = s.reads(&relay, &relay.last, &tx)?;
    s.fraud("Read: Expect of a transaction's inclusion", &exact, None, None, &[])?;
    s.fraud("Read: ExpectAtLeast of it", &at_least, None, None, &[])?;
    let h = relay.next(&[]);
    s.time += devnet::BLOCK_TIME * 1000;
    let c = s.claim_header("Header claim (parent final, once more)", &relayer, &h, &work(None))?;
    s.time += WINDOW;
    s.finalize("Finalize it too", c)?;
    let actors = s.fraud_actors(&exact, None, None, &[]);
    let stale = s.try_send("Read: Expect, after a header landed", &exact, actors, &[], Vec::new(), 0)?;
    assert!(stale.is_err(), "an exact read goes stale");
    let why = stale.unwrap_err();
    println!("Read: Expect, after a header landed: reverted, as it should ({})", &why[..why.len().min(120)]);
    s.fraud("Read: ExpectAtLeast, after a header landed", &at_least, None, None, &[])?;

    // The relayer's counts and whom it relays for.
    let (stake, _) = s.dry(|a| a.fraud().stake(&r.into_value()).copied())?;
    let stake = stake.ok_or(anyhow!("no stake"))?;
    assert_eq!((stake.claimed, stake.finalized, stake.acts_for), (16, 16, Some(bridge)));
    assert_eq!(s.finalized_events, 16);
    Ok(s.rows)
}

/// An `Unchecked` attestation: submits, and a read.
fn unchecked(elf: &[u8]) -> Result<Vec<Row>> {
    let n = DIFFICULTY_BLOCKS_COUNT as u64;
    let cp = devnet::checkpoint();
    let tip_time = (devnet::START + (n - 1) * devnet::BLOCK_TIME) * 1000;
    let mut s = Local::new(elf, &[], tip_time + 1000)?;
    s.initialize(&cp, PowMode::Unchecked)?;
    let mut relay = Relay::at(&cp);
    let tx = [0x42; 32];
    s.time += devnet::BLOCK_TIME * 1000;
    s.submit("Submit a header (Unchecked)", &relay.next(&[tx]))?;
    s.time += devnet::BLOCK_TIME * 1000;
    s.submit("Submit the next (Unchecked)", &relay.next(&[]))?;
    s.read_last_but_one(&relay, &tx, "Read: Expect of a transaction's inclusion (Unchecked)")?;
    Ok(s.rows)
}

impl Local {
    /// A state with the attestation deployed and these accounts funded,
    /// the payer among them; the clock at `time`.
    pub(crate) fn new(elf: &[u8], funded: &[(AccountId, u128)], time: u64) -> Result<Self> {
        let payer = PublicAccountSecret::new([0x50; 32]);
        let program = Program::new(Cow::Owned(elf.to_vec())).map_err(|e| anyhow!("program: {e}"))?;
        let att = AccountId::new([0xa7; 32]);
        let mut accounts = vec![(public_account_id(&payer), Account::funded(u128::from(u64::MAX)))];
        accounts.extend(funded.iter().map(|(a, b)| (*a, Account::funded(*b))));
        let state =
            GenesisBuilder::new().with_public_accounts(accounts).with_programs_at([(att, program, true)]).build();
        Ok(Local { state, att, payer, block: 1, time, rows: Vec::new(), finalized_events: 0 })
    }

    pub(crate) fn root_actor(&self) -> Actor {
        Actor::new(AccountId::for_public_pda(&self.att, &PdaSeed::new(state_seed())), self.att)
    }

    pub(crate) fn record_actor(&self, key: &[u8]) -> Actor {
        Actor::new(AccountId::new(record_account(self.att.value(), key)), self.att)
    }

    pub(crate) fn root_bytes(&self) -> Vec<u8> {
        let root = self.root_actor();
        self.state.get_account_by_id(root.account_id).data.actor_state(self.att).to_vec()
    }

    pub(crate) fn head(&self) -> Result<AttestationHead> {
        Ok(borsh::from_slice(&self.root_bytes())?)
    }

    pub(crate) fn record(&self, key: &[u8]) -> Option<Vec<u8>> {
        let account = self.record_actor(key).account_id;
        let bytes = self.state.get_account_by_id(account).data.actor_state(self.att).to_vec();
        (!bytes.is_empty()).then_some(bytes)
    }

    pub(crate) fn balance(&self, account: AccountId) -> Result<u128> {
        let a = self.state.get_account_by_id(account);
        decode_balance(a.data.actor_state(NATIVE_TOKEN_PROGRAM_ID)).map_err(|e| anyhow!("{e}"))
    }

    /// Dry-run `f` on the live records: what it returned, and the claims a
    /// message running it carries.
    pub(crate) fn dry<T>(&self, mut f: impl FnMut(&mut Attestation) -> T) -> Result<(T, Vec<attestation::Claim>)> {
        let head = self.head()?;
        let fetch = |k: &[u8]| Ok::<_, ()>(self.record(k));
        match attestation::dry_run(&head, fetch, &mut f) {
            Ok((out, _, claims)) => Ok((out, claims)),
            Err(RunError::Fetch(())) => bail!("fetch"),
            Err(e) => bail!("dry run: {e:?}"),
        }
    }

    pub(crate) fn initialize(&mut self, cp: &Checkpoint, pow: PowMode) -> Result<()> {
        let now = self.time;
        let records: Vec<Vec<u8>> = cp.start(pow, now)?.records().into_iter().map(|(k, _)| k).collect();
        let m = AttestationMessage::Initialize { checkpoint: borsh::to_vec(cp)?, now, pow };
        let mut actors = vec![(self.root_actor(), Authority::None)];
        actors.extend(records.iter().map(|k| (self.record_actor(k), Authority::None)));
        let pda = PublicAccountEvidence::Pda { program: self.att, seed: PdaSeed::new(state_seed()) };
        let what = match pow {
            PowMode::Unchecked => "Initialize (Unchecked)",
            PowMode::FraudProof(_) => "Initialize (FraudProof)",
        };
        self.send(what, &m, actors, &[], vec![pda], records.len())?;
        Ok(())
    }

    /// Send `m` to the root, signed by the payer and `signers`; fails if it
    /// fails.
    pub(crate) fn send(
        &mut self,
        what: &str,
        m: &AttestationMessage,
        actors: Vec<(Actor, Authority)>,
        signers: &[&PublicAccountSecret],
        evidence: Vec<PublicAccountEvidence>,
        records: usize,
    ) -> Result<u64> {
        match self.try_send(what, m, actors, signers, evidence, records)? {
            Ok(cycles) => Ok(cycles),
            Err(e) => bail!("{what}: failed: {e}"),
        }
    }

    /// [`Local::send`], giving the failure of a transaction that fails.
    pub(crate) fn try_send(
        &mut self,
        what: &str,
        m: &AttestationMessage,
        actors: Vec<(Actor, Authority)>,
        signers: &[&PublicAccountSecret],
        mut evidence: Vec<PublicAccountEvidence>,
        records: usize,
    ) -> Result<Result<u64, String>> {
        let payer = public_account_id(&self.payer);
        let mut secrets = vec![&self.payer];
        secrets.extend(signers.iter().filter(|s| public_account_id(s) != payer));
        let mut nonces = BTreeMap::new();
        let mut keys = Vec::new();
        for secret in secrets {
            let account = public_account_id(secret);
            let nonce = self.state.get_account_by_id(account).nonce;
            if nonce.0 == 0 {
                evidence.push(PublicAccountEvidence::Key(initial_key(secret)));
            }
            nonces.insert(account, nonce);
            keys.push(Signer::new(secret, nonce, KeyType::Schnorr, KeyType::Schnorr));
        }
        let gas_limit = DEFAULT_PUBLIC_CYCLE_BUDGET;
        let fee = FeeDeclaration::new(payer, gas_limit, 0, u128::from(gas_limit) * 16);
        let root = self.root_actor();
        let tx_message = TxMessage::new(root, borsh::to_vec(m)?, actors, nonces, Some(fee), evidence);
        let witness = WitnessSet::sign(&tx_message, &self.state.zone(), &keys);
        let tx = PublicTransaction::new(tx_message, witness);
        let bytes = LeeTransaction::Public(tx.clone()).charged_bytes()?;
        let (charge, diff) =
            ValidatedStateDiff::from_public_transaction_metered(&tx, &self.state, self.block, self.time, gas_limit);
        let diff = diff.map_err(|e| anyhow!("{what}: not includable: {e}"))?;
        let events = self.state.apply_state_diff(diff).map_err(|e| anyhow!("{what}: apply: {e}"))?;
        self.block += 1;
        if let Some(e) = charge.revert {
            return Ok(Err(e));
        }
        for e in events.iter().filter(|e| e.account_id == self.att && e.event.selector == HEADER_FINALIZED) {
            let f: HeaderFinalized = borsh::from_slice(&e.event.data)?;
            let (stake, _) = self.dry(|a| a.fraud().stake(&f.relayer).copied())?;
            assert_eq!(f.acts_for, stake.and_then(|s| s.acts_for), "{what}: the event names whom it relays for");
            let (main, _) = self.dry(|a| a.is_on_main_chain(&f.block))?;
            assert!(main, "{what}: the event's block is on the main chain");
            self.finalized_events += 1;
        }
        println!("{what}: {} cycles, {bytes} bytes, {records} records", charge.cycles);
        self.rows.push(Row { what: what.to_string(), cycles: charge.cycles, bytes, records });
        Ok(Ok(charge.cycles))
    }

    /// The actors of a message to the root: its records, `signer` signing as
    /// its actor under the program, `deposit` paying from its native balance,
    /// `payees` credited.
    pub(crate) fn fraud_actors(
        &self,
        m: &AttestationMessage,
        signer: Option<AccountId>,
        deposit: Option<AccountId>,
        payees: &[AccountId],
    ) -> Vec<(Actor, Authority)> {
        let mut actors = vec![(self.root_actor(), Authority::None)];
        for key in m.declared_records() {
            actors.push((self.record_actor(&key), Authority::None));
        }
        if let Some(p) = signer {
            actors.push((Actor::new(p, self.att), Authority::Signer));
        }
        let vault = AccountId::new(state_account(self.att.value()));
        if !payees.is_empty() || deposit.is_some() {
            actors.push((Actor::native_balance(vault), Authority::None));
        }
        if let Some(p) = deposit {
            actors.push((Actor::native_balance(p), Authority::Signer));
        }
        for p in payees {
            actors.push((Actor::native_balance(*p), Authority::None));
        }
        actors
    }

    pub(crate) fn fraud(
        &mut self,
        what: &str,
        m: &AttestationMessage,
        signer: Option<&PublicAccountSecret>,
        deposit: Option<AccountId>,
        payees: &[AccountId],
    ) -> Result<u64> {
        let actors = self.fraud_actors(m, signer.map(public_account_id), deposit, payees);
        let records = m.declared_records().len();
        let signers: Vec<&PublicAccountSecret> = signer.into_iter().collect();
        self.send(what, m, actors, &signers, Vec::new(), records)
    }

    pub(crate) fn claim_header(
        &mut self,
        what: &str,
        claimant: &PublicAccountSecret,
        h: &Header,
        work: &HeaderWork,
    ) -> Result<ClaimId> {
        let c = public_account_id(claimant).into_value();
        let now = self.time;
        let (id, claims) = self.dry(|a| a.claim_header(&c, &h.header, &h.tx_root, h.tx_count, work, now))?;
        let id = id.map_err(|e| anyhow!("{what}: {e:?}"))?;
        let m = AttestationMessage::ClaimHeader {
            claimant: c,
            now,
            header: h.header.clone(),
            tx_root: h.tx_root,
            tx_count: h.tx_count,
            work: *work,
            claims,
        };
        self.fraud(what, &m, Some(claimant), None, &[])?;
        Ok(id)
    }

    pub(crate) fn claim_headers(
        &mut self,
        what: &str,
        claimant: &PublicAccountSecret,
        headers: Vec<ClaimedHeader>,
    ) -> Result<Vec<ClaimId>> {
        let c = public_account_id(claimant).into_value();
        let now = self.time;
        let (ids, claims) = self.dry(|a| a.claim_headers(&c, &headers, now))?;
        let ids = ids.map_err(|e| anyhow!("{what}: {e:?}"))?;
        let m = AttestationMessage::ClaimHeaders { claimant: c, now, headers, claims };
        self.fraud(what, &m, Some(claimant), None, &[])?;
        Ok(ids)
    }

    /// Finalize `ids` as one: how many headers joined the chain.
    pub(crate) fn finalize_all(&mut self, what: &str, ids: &[ClaimId]) -> Result<usize> {
        let now = self.time;
        let (out, claims) = self.dry(|a| a.finalize_all(ids, now))?;
        let done = out.map_err(|e| anyhow!("{what}: {e:?}"))?;
        let m = AttestationMessage::FinalizeAll { now, ids: ids.to_vec(), claims };
        self.fraud(what, &m, None, None, &[])?;
        Ok(done.iter().filter(|f| matches!(f, Finalized::Header(_))).count())
    }

    pub(crate) fn finalize(&mut self, what: &str, claim: ClaimId) -> Result<()> {
        let now = self.time;
        let (out, claims) = self.dry(|a| a.finalize(&claim, now))?;
        out.map_err(|e| anyhow!("{what}: {e:?}"))?;
        let m = AttestationMessage::Finalize { now, claim, claims };
        self.fraud(what, &m, None, None, &[])?;
        Ok(())
    }

    pub(crate) fn submit(&mut self, what: &str, h: &Header) -> Result<()> {
        let now = self.time;
        let (out, claims) = self.dry(|a| a.submit_header(&h.header, &h.tx_root, h.tx_count, now))?;
        out.map_err(|e| anyhow!("{what}: {e:?}"))?;
        let m = h.submit(now, claims);
        self.fraud(what, &m, None, None, &[])?;
        Ok(())
    }

    pub(crate) fn read_last_but_one(&mut self, relay: &Relay, tx: &[u8; 32], what: &str) -> Result<()> {
        let last = *relay.chain.get(&relay.last).ok_or(anyhow!("tip"))?;
        self.read_in(relay, &last.prev, tx, what)
    }

    pub(crate) fn read_in(&mut self, relay: &Relay, block: &[u8; 32], tx: &[u8; 32], what: &str) -> Result<()> {
        let (m, _) = self.reads(relay, block, tx)?;
        self.fraud(what, &m, None, None, &[])?;
        Ok(())
    }

    /// The reads of where the attestation places `tx` in `block`, as
    /// another program makes them: an `Expect` of the root and the records
    /// the placement used, and the `ExpectAtLeast` of the same.
    pub(crate) fn reads(
        &mut self,
        relay: &Relay,
        block: &[u8; 32],
        tx: &[u8; 32],
    ) -> Result<(AttestationMessage, AttestationMessage)> {
        let proof = relay.prove_in(block, tx).ok_or(anyhow!("no inclusion proof"))?;
        let root = self.root_bytes();
        let (place, claims) = self.dry(|a| a.verify_inclusion(tx, &proof))?;
        let place = place.map_err(|e| anyhow!("read: {e:?}"))?;
        assert_eq!(&place.block_hash, block);
        let read = AttestationClaims { root, claims };
        let at_least =
            expect_at_least(&read, vec![(place.height, place.block_hash)]).map_err(|e| anyhow!("read: {e}"))?;
        Ok((AttestationMessage::Expect { root: read.root, claims: read.claims }, at_least))
    }
}
