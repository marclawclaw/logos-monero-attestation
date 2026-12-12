//! `zxmr_smoke fraud`: the attestation in `FraudProof` mode on a sequencer,
//! with real RandomX claims and disputes, stakes and bonds in the native
//! token.
//!
//! On a synthetic checkpoint of difficulty 1 (so a true `R` meets it):
//!
//! 1. relayers H (honest) and L (liar) and challengers W1-W4 are funded from
//!    the payer, which pays every fee, so their balances move only by
//!    stakes, bonds and payouts; H and L stake;
//! 2. H claims the real cache of the next block's seed (the superscalar
//!    programs stored) and a true header on the tip; L claims a sibling
//!    header with a forged `R`, its run true up to a hash chunk near the end,
//!    and a child of it;
//! 3. W4 challenges L's header and W2 H's cache claim; W1, W2 and W3
//!    challenge L's header, and W1 H's cache claim, as their disputes are
//!    played;
//! 4. W2 and W3, steering to a fill chunk and a loop end where L's run is
//!    true, lose to L's one-step; W1, steering to an Argon2d block, loses to
//!    H's; W2 never answers H's first bisection and times out;
//! 5. W1 bisects honestly down to L's first forged step: L's own witness
//!    convicts it, its stake is slashed (W1 takes its bond and half the
//!    stake, half is burnt), W4's dispute is closed with its bond back, L's
//!    child claim dropped;
//! 6. H's cache claim and header finalize; H unstakes and withdraws.
//!
//! It prints each transaction's gas and the balances before and after.
//!
//! ```text
//! LEE_WALLET_HOME_DIR=<wallet> zxmr_smoke fraud <attestation.bin> <payer> [<attestation>]
//! ```

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::{anyhow, bail, Result};
use lee::{AccountId, Actor, Authority, PublicAccountEvidence};
use lee_core::{
    native_token::{self, decode_balance, NATIVE_TOKEN_PROGRAM_ID},
    program::PdaSeed,
};
use sequencer_service_rpc::RpcClient as _;
use zxmr_monero::{
    block::hash_block,
    chain::{seed_height, CheckpointEntry},
    difficulty::DIFFICULTY_BLOCKS_COUNT,
    fraud::{CacheCommit, Dispute, DisputeId, Settlement, StepMachine},
    store::RunError,
    Error, Hash,
};
use zxmr_program_core::{
    attestation::{
        self, burn_account, burn_seed, record_account, state_account, Attestation, AttestationMessage, CacheWork,
        Checkpoint, Claim, ClaimId, FraudProofParams, HeaderWork, PowMode,
    },
    devnet::{self, Header, Relay},
    tokens::TokenPlan,
};
use zxmr_randomx::{
    fraud::RandomX,
    prover::{Run, SealedCache},
    StepKind,
};

use crate::{deploy, now_ms, Smoke, Wallet, LAG};

pub mod private;

const STAKE: u128 = 1_000_000;
const BOND: u128 = 50_000;
const BURN_BPS: u16 = 5_000;
const SPLIT: u32 = 16;
/// Windows, in LEZ milliseconds.
const CHALLENGE_WINDOW: u64 = 240_000;
const RESPONSE_WINDOW: u64 = 120_000;
const WITHDRAW_DELAY: u64 = 10_000;

/// A forged root, for the liar's run from its forge point on.
fn forged(step: u64) -> [u8; 32] {
    let mut r = [0xf0; 32];
    r[..8].copy_from_slice(&step.to_le_bytes());
    r
}

/// [`devnet::checkpoint_from`] at difficulty 1 a block, so that any `R`
/// meets the next block's difficulty.
fn checkpoint(start: u64) -> Checkpoint {
    let mut cp = devnet::checkpoint_from(start);
    for (i, e) in cp.entries.iter_mut().enumerate() {
        *e = CheckpointEntry { cumulative_difficulty: i as u128 + 1, ..*e };
    }
    cp
}

/// One side of a dispute: the claimant's run (true before `forge_from`,
/// forged from it), and the step the challenger steers to.
struct Side<'a> {
    run: &'a mut Run,
    forge_from: u64,
    target: u64,
    /// Keep checkpoints at the agreed step (the cache part has none of its
    /// own).
    checkpoints: bool,
}

impl Side<'_> {
    fn root_at(&mut self, p: u64) -> [u8; 32] {
        if p >= self.forge_from {
            forged(p)
        } else {
            self.run.root_at(p)
        }
    }
}

/// Gas rows: (message, message bytes, exec gas, success).
type Rows = Vec<(String, usize, u64, bool)>;

pub async fn run(mut w: Wallet, args: &[String]) -> Result<()> {
    let [att_bin, payer, rest @ ..] = args else {
        bail!("usage: zxmr_smoke fraud <attestation.bin> <payer> [<attestation>]");
    };
    let payer: AccountId = payer.trim_start_matches("Public/").parse().map_err(|e| anyhow!("payer: {e:?}"))?;
    let att = match rest {
        [a] => a.parse().map_err(|e| anyhow!("program: {e:?}"))?,
        _ => deploy(&mut w, "attestation", std::fs::read(att_bin)?, payer).await?,
    };
    let tokens = zxmr_program_core::TokenPrograms { token: [0; 32], ata: [0; 32] };
    let mut s = Smoke { w, payer, zxmr: att, att, tokens };
    let mut rows: Rows = Vec::new();
    let cp = init(&mut s, params(CHALLENGE_WINDOW, RESPONSE_WINDOW), &mut rows).await?;
    run_on(s, cp, rows).await
}

/// The run's attestation config, with these windows.
fn params(challenge_window: u64, response_window: u64) -> FraudProofParams {
    FraudProofParams {
        machine: RandomX.id(),
        challenge_window,
        response_window,
        stake: STAKE,
        burn_bps: BURN_BPS,
        withdraw_delay: WITHDRAW_DELAY,
        challenger_bond: BOND,
        split: SPLIT,
    }
}

/// Initialize the attestation in `FraudProof` mode with `params`, its tip
/// near the wall clock; an attestation already initialized keeps its
/// checkpoint, rebuilt from its tip (and must have `params`).
async fn init(s: &mut Smoke, params: FraudProofParams, rows: &mut Rows) -> Result<Checkpoint> {
    let att = s.att;
    let (image, immutable) = s.program_header(att).await?;
    println!("attestation {att} image id {} immutable {immutable}", hex::encode(image));
    let n = DIFFICULTY_BLOCKS_COUNT as u64;
    let pow = PowMode::FraudProof(params);
    let cp = if s.root_bytes(att).await.unwrap_or_default().is_empty() {
        let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let cp = checkpoint(now_s - (n + 1) * devnet::BLOCK_TIME);
        let now = now_ms()? - LAG;
        let records: Vec<Vec<u8>> = cp.start(pow, now)?.records().into_iter().map(|(k, _)| k).collect();
        let init = AttestationMessage::Initialize { checkpoint: borsh::to_vec(&cp)?, now, pow };
        let gas = s
            .send_to("initialize (FraudProof)", att, &init, &records, vec![], &TokenPlan::default(), true, &[])
            .await?;
        rows.push(("Initialize (FraudProof, 735-block checkpoint)".into(), borsh::to_vec(&init)?.len(), gas, true));
        cp
    } else {
        let (tip, _) = s.att_dry(|a| *a.chain().tip()).await?;
        let cp = checkpoint(tip.timestamp - (n - 1) * devnet::BLOCK_TIME);
        assert_eq!(cp.entries.last().map(|e| e.hash), Some(tip.hash), "the attestation's checkpoint");
        cp
    };
    let head = s.att_root().await?;
    assert_eq!(head.config.pow, pow, "the attestation's config");
    println!("config hash {}", hex::encode(head.config.hash()));
    Ok(cp)
}

async fn run_on(mut s: Smoke, cp: Checkpoint, mut rows: Rows) -> Result<()> {
    let att = s.att;

    // Parties, funded from the payer.
    let names = ["H", "L", "W1", "W2", "W3", "W4"];
    let mut who = BTreeMap::new();
    for name in names {
        let a = s.w.create_new_account_public(None).0;
        who.insert(name, a);
    }
    s.w.store_persistent_data()?;
    for name in names {
        let amount = if name.starts_with('W') { 3 * BOND } else { STAKE + BOND };
        s.fund(who[name], amount).await?;
    }
    let (h, l, w1, w2, w3, w4) = (who["H"], who["L"], who["W1"], who["W2"], who["W3"], who["W4"]);
    let vault = AccountId::new(state_account(att.value()));
    let sink = AccountId::new(burn_account(att.value()));
    let mut watched: Vec<(&str, AccountId)> = names.iter().map(|n| (*n, who[n])).collect();
    watched.extend([("vault", vault), ("burn sink", sink)]);
    let before = s.balances(&watched).await?;

    for (name, r) in [("H", h), ("L", l)] {
        let now = now_ms()? - LAG;
        let (out, claims) = s.att_dry(|a| a.stake(r.value(), now)).await?;
        assert_eq!(out, Ok(STAKE));
        let m = AttestationMessage::Stake { relayer: *r.value(), now, claims };
        s.fraud_send(&format!("stake {name}"), &m, Some(r), Some(r), &[], false, false, &mut rows).await?;
    }

    // The next block's seed, its cache and the true run of each header.
    let mut relay = Relay::at(&cp);
    let tip = relay.last;
    let key = next_seed(&cp)?;
    let t = std::time::Instant::now();
    let mut cache_run = Run::cache(&key).ok_or(anyhow!("cache"))?;
    cache_run.checkpoint();
    let cache_steps = cache_run.run_to_end();
    let (root, programs_hash) = cache_run.cache_commit().ok_or(anyhow!("cache commit"))?;
    let commit = CacheCommit { root, programs: programs_hash };
    let programs = borsh::to_vec(&cache_run.state().superscalar)?;
    let sealed = Arc::new(SealedCache::new(zxmr_randomx::cache(&key).ok_or(anyhow!("cache"))?.0));
    println!(
        "cache of {}: {cache_steps} steps, {} program bytes, in {:.1?}",
        hex::encode(key),
        programs.len(),
        t.elapsed()
    );

    // H's cache claim.
    let work = CacheWork { key, commit, steps: cache_steps };
    let now = now_ms()? - LAG;
    let (cache_claim, claims) = s.att_dry(|a| a.claim_cache(h.value(), &work, &programs, &RandomX, now)).await?;
    let cache_claim = cache_claim?;
    let m = AttestationMessage::ClaimCache { claimant: *h.value(), now, work, programs: programs.clone(), claims };
    s.fraud_send("H claims the cache", &m, Some(h), None, &[], false, false, &mut rows).await?;

    // H's true header.
    let h1 = relay.next_on(tip, &[]);
    let mut true_run = Run::hash(sealed.clone(), &blob(&h1)?);
    let steps = true_run.run_to_end();
    let r = true_run.state().result().ok_or(anyhow!("no result"))?;
    drop(true_run);
    let honest = HeaderWork { r, steps, cache: cache_claim, parent: None };
    let h1_claim = s.claim_header("H claims a true header", h, &h1, &honest, &mut rows).await?;

    // L's sibling, forged from a hash chunk near the end, and its child.
    let l1 = relay.next_on(tip, &[]);
    let l1_hash = relay.last;
    let l2 = relay.next_on(l1_hash, &[]);
    let t = std::time::Instant::now();
    let mut lie = Run::hash(sealed.clone(), &blob(&l1)?);
    let l_steps = lie.run_to_end();
    println!("L's header: {l_steps} steps, run in {:.1?}", t.elapsed());
    let find = |run: &mut Run, from: u64, kind: StepKind, skip: u64| -> u64 {
        run.seek(from);
        while run.state().kind() != kind {
            run.advance();
        }
        let first = run.step_index();
        first + skip
    };
    let t_hash_chunk = find(&mut lie, l_steps - 200, StepKind::HashScratchpad, 10);
    let t_fill = find(&mut lie, 0, StepKind::FillScratchpad, 5);
    let t_loop_end = find(&mut lie, 2_000_000, StepKind::LoopEnd, 0);
    let t_argon = find(&mut cache_run, 400_000, StepKind::ArgonBlock, 0);
    for (name, t) in [("hash chunk", t_hash_chunk), ("fill chunk", t_fill), ("loop end", t_loop_end)] {
        lie.seek(t);
        println!("{name} at {t}: {:?}", lie.state().kind());
    }
    cache_run.seek(t_argon);
    println!("Argon2d block at {t_argon}: {:?}", cache_run.state().kind());
    let forge_from = t_hash_chunk + 1;
    let forged_work = HeaderWork { r: [0; 32], steps: l_steps, cache: cache_claim, parent: None };
    let l1_claim = s.claim_header("L claims a forged header", l, &l1, &forged_work, &mut rows).await?;
    let l2_work = HeaderWork { r: [0; 32], steps: l_steps, cache: cache_claim, parent: Some(l1_claim) };
    let l2_claim = s.claim_header("L claims a child of it", l, &l2, &l2_work, &mut rows).await?;

    // W4's challenge pauses L's claim until it is closed; W2's on H's cache
    // claim will time out. The others are opened as they are played, each
    // party answering within the response window.
    let close = s.challenge(w4, l1_claim, "W4 challenges L's header", &mut rows).await?;
    let e = s.challenge(w2, cache_claim, "W2 challenges H's cache", &mut rows).await?;

    // E: H's first bisection, which W2 leaves unanswered.
    {
        let mut side = Side { run: &mut cache_run, forge_from: u64::MAX, target: 0, checkpoints: false };
        s.bisect(&e, h, &mut side, &mut rows, "E").await?;
    }
    let e_deadline = s.dispute(&e).await?.deadline;

    // B, C: W2, W3 steer to steps where L's run is true and lose.
    let b = s.challenge(w2, l1_claim, "W2 challenges L's header", &mut rows).await?;
    let mut side = Side { run: &mut lie, forge_from, target: t_fill, checkpoints: false };
    let out = s.play(&b, l, w2, &mut side, &mut rows, "B (fill chunk)").await?;
    assert_eq!(out, Settlement::pay(*l.value(), BOND), "L wins B");
    let c = s.challenge(w3, l1_claim, "W3 challenges L's header", &mut rows).await?;
    let mut side = Side { run: &mut lie, forge_from, target: t_loop_end, checkpoints: false };
    let out = s.play(&c, l, w3, &mut side, &mut rows, "C (loop end)").await?;
    assert_eq!(out, Settlement::pay(*l.value(), BOND), "L wins C");
    // D: W1 steers H's cache claim to an Argon2d block and loses; first a
    // witness that does not open the agreed root, refused.
    let d = s.challenge(w1, cache_claim, "W1 challenges H's cache", &mut rows).await?;
    let mut side = Side { run: &mut cache_run, forge_from: u64::MAX, target: t_argon, checkpoints: true };
    let out = s.play(&d, h, w1, &mut side, &mut rows, "D (Argon2d block)").await?;
    assert_eq!(out, Settlement::pay(*h.value(), BOND), "H wins D");
    // A: W1 bisects honestly to L's first forged step; L's witness convicts it.
    let a = s.challenge(w1, l1_claim, "W1 challenges L's header", &mut rows).await?;
    let mut side = Side { run: &mut lie, forge_from, target: forge_from - 1, checkpoints: false };
    let out = s.play(&a, l, w1, &mut side, &mut rows, "A (hash chunk)").await?;
    let burnt = STAKE * u128::from(BURN_BPS) / 10_000;
    let expected = Settlement {
        payouts: vec![zxmr_monero::fraud::Payout { to: *w1.value(), amount: BOND + STAKE - burnt }],
        burnt,
    };
    assert_eq!(out, expected, "W1 wins A, L is slashed");

    // After the slash: W4's dispute closes, L's child is dropped.
    let (out, claims) = s.att_dry(|a| a.close_dispute(&close)).await?;
    assert_eq!(out?, Settlement::pay(*w4.value(), BOND));
    let m = AttestationMessage::CloseDispute { dispute: close, claims };
    s.fraud_send("close W4's dispute (bond back)", &m, None, None, &[w4], false, false, &mut rows).await?;
    let (out, claims) = s.att_dry(|a| a.drop_claim(&l2_claim)).await?;
    out?;
    let m = AttestationMessage::DropClaim { claim: l2_claim, claims };
    s.fraud_send("drop L's child claim", &m, None, None, &[], false, false, &mut rows).await?;

    // E times out: W2 never chose.
    while now_ms()? - LAG <= e_deadline {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let now = now_ms()? - LAG;
    let (out, claims) = s.att_dry(|a| a.timeout(&e, now)).await?;
    assert_eq!(out?, Settlement::pay(*h.value(), BOND));
    let m = AttestationMessage::Timeout { now, dispute: e, claims };
    s.fraud_send("timeout E (W2 did not choose)", &m, None, None, &[h], false, false, &mut rows).await?;

    // H's claims finalize once their windows ran.
    for (what, claim) in [("finalize H's cache claim", cache_claim), ("finalize H's header claim", h1_claim)] {
        loop {
            let now = now_ms()? - LAG;
            let (out, claims) = s.att_dry(|a| a.finalize(&claim, now)).await?;
            match out {
                Ok(()) => {
                    let m = AttestationMessage::Finalize { now, claim, claims };
                    s.fraud_send(what, &m, None, None, &[], false, false, &mut rows).await?;
                    break;
                }
                Err(Error::NotFinalYet) => tokio::time::sleep(Duration::from_secs(5)).await,
                Err(e) => bail!("{what}: {e:?}"),
            }
        }
    }
    let (tip, _) = s.att_dry(|a| *a.chain().tip()).await?;
    println!("tip {} at height {}", hex::encode(tip.hash), tip.height);
    assert_eq!(tip.hash, h1_hash(&h1)?, "H's header is the tip");

    // H leaves.
    let now = now_ms()? - LAG;
    let (out, claims) = s.att_dry(|a| a.unstake(h.value(), now)).await?;
    out?;
    let m = AttestationMessage::Unstake { relayer: *h.value(), now, claims };
    s.fraud_send("H unstakes", &m, Some(h), None, &[], false, false, &mut rows).await?;
    tokio::time::sleep(Duration::from_millis(WITHDRAW_DELAY + 1000)).await;
    let now = now_ms()? - LAG;
    let (out, claims) = s.att_dry(|a| a.withdraw(h.value(), now)).await?;
    assert_eq!(out?, Settlement::pay(*h.value(), STAKE));
    let m = AttestationMessage::Withdraw { relayer: *h.value(), now, claims };
    s.fraud_send("H withdraws its stake", &m, None, None, &[h], false, false, &mut rows).await?;

    let after = s.balances(&watched).await?;
    println!("\n| Account | Before | After | Change |\n| --- | ---: | ---: | ---: |");
    for ((name, _), (b, a)) in watched.iter().zip(before.iter().zip(&after)) {
        println!("| {name} | {b} | {a} | {} |", *a as i128 - *b as i128);
    }
    println!("\n| Message | Message bytes | Exec gas | Success |\n| --- | ---: | ---: | --- |");
    for (what, bytes, gas, ok) in &rows {
        println!("| {what} | {bytes} | {gas} | {ok} |");
    }
    Ok(())
}

/// The seed key of the block after the checkpoint's tip.
fn next_seed(cp: &Checkpoint) -> Result<Hash> {
    let height = cp.entries.last().ok_or(anyhow!("empty checkpoint"))?.height + 1;
    let sh = seed_height(height);
    let seeds = cp.seeds.iter().copied();
    let entries = cp.entries.iter().map(|e| (e.height, e.hash));
    seeds.chain(entries).find(|(h, _)| *h == sh).map(|(_, k)| k).ok_or(anyhow!("no seed"))
}

fn blob(h: &Header) -> Result<Vec<u8>> {
    Ok(hash_block(&h.header, &h.tx_root, h.tx_count).map_err(|e| anyhow!("{e:?}"))?.pow_blob)
}

fn h1_hash(h: &Header) -> Result<Hash> {
    Ok(hash_block(&h.header, &h.tx_root, h.tx_count).map_err(|e| anyhow!("{e:?}"))?.hash)
}

impl Smoke {
    /// `challenger` challenges `claim` on its bond.
    async fn challenge(
        &mut self,
        challenger: AccountId,
        claim: ClaimId,
        what: &str,
        rows: &mut Rows,
    ) -> Result<DisputeId> {
        let now = now_ms()? - LAG;
        let (out, claims) = self.att_dry(|a| a.challenge(challenger.value(), &claim, &RandomX, now)).await?;
        let id = out.map_err(|e| anyhow!("{what}: {e:?}"))?;
        let m = AttestationMessage::Challenge { challenger: *challenger.value(), now, claim, claims };
        self.fraud_send(what, &m, Some(challenger), Some(challenger), &[], false, false, rows).await?;
        Ok(id)
    }

    /// Move `amount` of the payer's native balance to `to`, a new account.
    async fn fund(&mut self, to: AccountId, amount: u128) -> Result<()> {
        let from = Actor::native_balance(self.payer);
        let actors = vec![(from, Authority::Signer), (Actor::native_balance(to), Authority::None)];
        let m = native_token::Message::Transfer { to, amount };
        self.submit(&format!("fund {to}"), from, &m, actors, &[to], &[to]).await?;
        Ok(())
    }

    async fn native_balance(&self, account: AccountId) -> Result<u128> {
        let view =
            self.w.client_owned().get_account_view(Actor::native_balance(account)).await.map_err(|e| anyhow!("{e}"))?;
        Ok(match view {
            Some(a) => decode_balance(a.data.actor_state(NATIVE_TOKEN_PROGRAM_ID)).map_err(|e| anyhow!("{e}"))?,
            None => 0,
        })
    }

    async fn balances(&self, accounts: &[(&str, AccountId)]) -> Result<Vec<u128>> {
        let mut out = Vec::new();
        for (_, a) in accounts {
            out.push(self.native_balance(*a).await?);
        }
        Ok(out)
    }

    /// Dry-run `f` on the attestation's records, fetching them as it asks:
    /// what it returned and the claims a message running it carries.
    async fn att_dry<T>(&self, mut f: impl FnMut(&mut Attestation) -> T) -> Result<(T, Vec<Claim>)> {
        let head = self.att_root().await?;
        let mut fetched: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        loop {
            let fetch = |k: &[u8]| fetched.get(k).cloned().ok_or_else(|| k.to_vec());
            match attestation::dry_run(&head, fetch, &mut f) {
                Ok((out, _, claims)) => return Ok((out, claims)),
                Err(RunError::Fetch(key)) => {
                    let value = self.record_bytes(self.att, &key).await?;
                    fetched.insert(key, value);
                }
                Err(e) => bail!("dry run: {e:?}"),
            }
        }
    }

    async fn dispute(&self, id: &DisputeId) -> Result<Dispute> {
        let (d, _) = self.att_dry(|a| a.fraud().dispute(id).cloned()).await?;
        d.ok_or(anyhow!("no dispute"))
    }

    /// Send a fraud-proof message to the root: `signer` signs as its actor
    /// under the program, `deposit` pays from its native balance (signing
    /// that too), `payees` and, if `burns`, the burn sink are credited.
    #[allow(clippy::too_many_arguments)]
    async fn fraud_send(
        &mut self,
        what: &str,
        m: &AttestationMessage,
        signer: Option<AccountId>,
        deposit: Option<AccountId>,
        payees: &[AccountId],
        burns: bool,
        expect_failure: bool,
        rows: &mut Rows,
    ) -> Result<u64> {
        let att = self.att;
        let root = Actor::new(AccountId::new(state_account(att.value())), att);
        let mut actors = vec![(root, Authority::None)];
        for c in m.claims().unwrap_or_default() {
            actors.push((Actor::new(AccountId::new(record_account(att.value(), &c.key)), att), Authority::None));
        }
        let mut signers = Vec::new();
        if let Some(p) = signer {
            actors.push((Actor::new(p, att), Authority::Signer));
            signers.push(p);
        }
        let vault = AccountId::new(state_account(att.value()));
        if !payees.is_empty() || deposit.is_some() || burns {
            actors.push((Actor::native_balance(vault), Authority::None));
        }
        if let Some(p) = deposit {
            actors.push((Actor::native_balance(p), Authority::Signer));
            if !signers.contains(&p) {
                signers.push(p);
            }
        }
        for p in payees {
            actors.push((Actor::native_balance(*p), Authority::None));
        }
        let mut evidence = Vec::new();
        if burns {
            let sink = AccountId::new(burn_account(att.value()));
            actors.push((Actor::native_balance(sink), Authority::None));
            if self.native_balance(sink).await? == 0 {
                evidence.push(PublicAccountEvidence::Pda { program: att, seed: PdaSeed::new(burn_seed()) });
            }
        }
        let bytes = borsh::to_vec(m)?.len();
        let (ok, gas) = self.submit_raw(what, root, m, actors, &signers, &[], evidence).await?;
        rows.push((what.to_string(), bytes, gas, ok));
        if ok == expect_failure {
            bail!("{what}: success {ok}, expected {}", !expect_failure);
        }
        Ok(gas)
    }

    async fn claim_header(
        &mut self,
        what: &str,
        claimant: AccountId,
        h: &Header,
        work: &HeaderWork,
        rows: &mut Rows,
    ) -> Result<ClaimId> {
        let now = now_ms()? - LAG;
        let (out, claims) =
            self.att_dry(|a| a.claim_header(claimant.value(), &h.header, &h.tx_root, h.tx_count, work, now)).await?;
        let id = out.map_err(|e| anyhow!("{what}: {e:?}"))?;
        let m = AttestationMessage::ClaimHeader {
            claimant: *claimant.value(),
            now,
            header: h.header.clone(),
            tx_root: h.tx_root,
            tx_count: h.tx_count,
            work: *work,
            claims,
        };
        self.fraud_send(what, &m, Some(claimant), None, &[], false, false, rows).await?;
        Ok(id)
    }

    /// The claimant's bisection of `id`'s range, from `side`.
    async fn bisect(
        &mut self,
        id: &DisputeId,
        claimant: AccountId,
        side: &mut Side<'_>,
        rows: &mut Rows,
        name: &str,
    ) -> Result<()> {
        let d = self.dispute(id).await?;
        let parts = d.parts(SPLIT);
        let points = d.points(parts);
        let roots: Vec<[u8; 32]> = points[1..parts as usize].iter().map(|&p| side.root_at(p)).collect();
        let now = now_ms()? - LAG;
        let (out, claims) = self.att_dry(|a| a.bisect(claimant.value(), id, roots.clone(), now)).await?;
        out.map_err(|e| anyhow!("bisect: {e:?}"))?;
        let m = AttestationMessage::Bisect { caller: *claimant.value(), now, dispute: *id, roots, claims };
        self.fraud_send(
            &format!("{name}: bisect [{}, {}]", d.lo, d.hi),
            &m,
            Some(claimant),
            None,
            &[],
            false,
            false,
            rows,
        )
        .await?;
        Ok(())
    }

    /// Play dispute `id` out: the claimant bisects from `side`, the
    /// challenger picks the part holding `side.target`, and the claimant
    /// gives the witness of the last step. Returns the settlement.
    async fn play(
        &mut self,
        id: &DisputeId,
        claimant: AccountId,
        challenger: AccountId,
        side: &mut Side<'_>,
        rows: &mut Rows,
        name: &str,
    ) -> Result<Settlement> {
        let t = std::time::Instant::now();
        self.narrow(id, claimant, challenger, side, rows, name).await?;
        let d = self.dispute(id).await?;
        let witness = side.run.witness_at(d.lo);
        let kind = {
            side.run.seek(d.lo);
            side.run.state().kind()
        };
        let now = now_ms()? - LAG;
        if side.checkpoints {
            // A witness that does not open the agreed root: refused,
            // and charged only the cycles it ran.
            let mut bad: zxmr_randomx::Witness = borsh::from_slice(&witness)?;
            if let zxmr_randomx::Witness::Running(s) = &mut bad {
                s.state.seed[7] ^= 1;
            }
            let bad = borsh::to_vec(&bad)?;
            let (out, claims) = self.att_dry(|a| a.one_step(claimant.value(), id, &bad, &RandomX, now)).await?;
            assert_eq!(out, Err(Error::BadWitness));
            let m = AttestationMessage::OneStep { caller: *claimant.value(), now, dispute: *id, witness: bad, claims };
            self.fraud_send(
                &format!("{name}: one-step, bad witness"),
                &m,
                Some(claimant),
                None,
                &[],
                false,
                true,
                rows,
            )
            .await?;
        }
        let (out, claims) = self.att_dry(|a| a.one_step(claimant.value(), id, &witness, &RandomX, now)).await?;
        let paid = out.map_err(|e| anyhow!("one step: {e:?}"))?;
        let payees: Vec<AccountId> = paid.payouts.iter().map(|p| AccountId::new(p.to)).collect();
        let m = AttestationMessage::OneStep { caller: *claimant.value(), now, dispute: *id, witness, claims };
        let what = format!("{name}: one-step at {} ({kind:?})", d.lo);
        self.fraud_send(&what, &m, Some(claimant), None, &payees, paid.burnt > 0, false, rows).await?;
        println!("{name}: played in {:.1?}", t.elapsed());
        Ok(paid)
    }

    /// Bisect dispute `id` down to one step: the claimant bisects from
    /// `side`, the challenger picks the part holding `side.target`.
    async fn narrow(
        &mut self,
        id: &DisputeId,
        claimant: AccountId,
        challenger: AccountId,
        side: &mut Side<'_>,
        rows: &mut Rows,
        name: &str,
    ) -> Result<()> {
        loop {
            let d = self.dispute(id).await?;
            if d.hi - d.lo == 1 {
                return Ok(());
            }
            self.bisect(id, claimant, side, rows, name).await?;
            let d = self.dispute(id).await?;
            let parts = d.parts(SPLIT);
            let points = d.points(parts);
            let target = side.target;
            let index = (0..parts)
                .find(|&j| points[j as usize] <= target && target < points[j as usize + 1])
                .ok_or(anyhow!("target out of range"))?;
            let now = now_ms()? - LAG;
            let (out, claims) = self.att_dry(|a| a.choose(challenger.value(), id, index, now)).await?;
            out.map_err(|e| anyhow!("choose: {e:?}"))?;
            let m = AttestationMessage::Choose { caller: *challenger.value(), now, dispute: *id, index, claims };
            self.fraud_send(
                &format!("{name}: choose part {index}"),
                &m,
                Some(challenger),
                None,
                &[],
                false,
                false,
                rows,
            )
            .await?;
            if side.checkpoints {
                let d = self.dispute(id).await?;
                side.run.seek(d.lo);
                side.run.checkpoint();
                side.run.retain_checkpoints(d.lo..=d.hi);
            }
        }
    }
}
