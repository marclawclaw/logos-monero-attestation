//! `zxmr_smoke private-step`: a dispute's last step proven in a
//! privacy-preserving transaction instead of run by the sequencer.
//!
//! The claimant sends `ProveStep` to its own private actor under the
//! attestation program: the private handler checks the step (RandomX, in
//! the caller's proof, unmetered) and sends the root a `StepVerdict`, which
//! the sequencer runs as the transaction's public part: the dispute's
//! settlement, with the claimant's grant lent from its public signature. The
//! fee is paid inside the proof by the wallet's private account.
//!
//! On a fresh attestation in `FraudProof` mode (long windows, so that
//! proving takes no one past a deadline), L stakes, claims the real cache
//! and a header forged from a hash chunk near the end; W2 and W1 challenge.
//!
//! * C: W2 steers to a loop end, where L's run is true; L proves the step
//!   privately, giving the cache claim's programs to the proof alone, and
//!   wins W2's bond.
//! * A: W1 bisects honestly to L's first forged step (a hash chunk); L's own
//!   witness, proven privately, convicts it: W1 takes its bond back and half
//!   of L's stake, half is burnt.
//!
//! It prints each private transaction's gas, fee, proof and transaction
//! size, and how long the wallet took to build, prove and send it.
//!
//! ```text
//! LEE_WALLET_HOME_DIR=<wallet> zxmr_smoke private-step <attestation.bin> <payer> <private account> [<attestation>]
//! ```
//!
//! The private account must be the wallet's own and hold enough native
//! token for two proven fees (about 10M each at the floor): shield some
//! first (`wallet auth-transfer send --from Public/<payer> --to Private/<account>`).

use std::borrow::Cow;

use lee::{privacy_preserving_transaction::circuit::ProgramCatalog, program::Program};
use wallet::{AccountIdentity, AccountMention};
use zxmr_program_core::attestation::{CacheCommit, StepVerdict};

use super::*;
use crate::proven::Proven;

/// Windows long enough for a proof on a laptop CPU.
const CHALLENGE_WINDOW: u64 = 4 * 3_600_000;
const RESPONSE_WINDOW: u64 = 3_600_000;

pub async fn run(mut w: Wallet, args: &[String]) -> Result<()> {
    let [att_bin, payer, private, rest @ ..] = args else {
        bail!("usage: zxmr_smoke private-step <attestation.bin> <payer> <private account> [<attestation>]");
    };
    let payer: AccountId = payer.trim_start_matches("Public/").parse().map_err(|e| anyhow!("payer: {e:?}"))?;
    let private: AccountId =
        private.trim_start_matches("Private/").parse().map_err(|e| anyhow!("private account: {e:?}"))?;
    let elf = std::fs::read(att_bin)?;
    let att = match rest {
        [a] => a.parse().map_err(|e| anyhow!("program: {e:?}"))?,
        _ => deploy(&mut w, "attestation", elf.clone(), payer).await?,
    };
    let program = Program::new(Cow::Owned(elf)).map_err(|e| anyhow!("attestation binary: {e}"))?;
    let catalog: ProgramCatalog = [(att, program.clone())].into_iter().collect();
    let tokens = zxmr_program_core::TokenPrograms { token: [0; 32], ata: [0; 32] };
    let mut s = Smoke { w, payer, zxmr: att, att, tokens };
    let (image, _) = s.program_header(att).await?;
    if image.chunks(4).map(|w| u32::from_le_bytes(w.try_into().expect("4 bytes"))).ne(program.id()) {
        bail!("the attestation program at {att} is not the binary given");
    }
    let mut rows: Rows = Vec::new();
    let mut proven: Vec<Proven> = Vec::new();
    let cp = init(&mut s, params(CHALLENGE_WINDOW, RESPONSE_WINDOW), &mut rows).await?;

    let names = ["L", "W1", "W2"];
    let mut who = BTreeMap::new();
    for name in names {
        who.insert(name, s.w.create_new_account_public(None).0);
    }
    s.w.store_persistent_data()?;
    for name in names {
        let amount = if name.starts_with('W') { 3 * BOND } else { STAKE + BOND };
        s.fund(who[name], amount).await?;
    }
    let (l, w1, w2) = (who["L"], who["W1"], who["W2"]);
    let now = now_ms()? - LAG;
    let (out, claims) = s.att_dry(|a| a.stake(l.value(), now)).await?;
    assert_eq!(out, Ok(STAKE));
    let m = AttestationMessage::Stake { relayer: *l.value(), now, claims };
    s.fraud_send("stake L", &m, Some(l), Some(l), &[], false, false, &mut rows).await?;

    // The next block's real cache, claimed by L, and its forged header.
    let key = next_seed(&cp)?;
    let mut cache_run = Run::cache(&key).ok_or(anyhow!("cache"))?;
    let cache_steps = cache_run.run_to_end();
    let (root, programs_hash) = cache_run.cache_commit().ok_or(anyhow!("cache commit"))?;
    let commit = CacheCommit { root, programs: programs_hash };
    let programs = borsh::to_vec(&cache_run.state().superscalar)?;
    drop(cache_run);
    let sealed = Arc::new(SealedCache::new(zxmr_randomx::cache(&key).ok_or(anyhow!("cache"))?.0));
    let work = CacheWork { key, commit, steps: cache_steps };
    let now = now_ms()? - LAG;
    let (cache_claim, claims) = s.att_dry(|a| a.claim_cache(l.value(), &work, &programs, &RandomX, now)).await?;
    let cache_claim = cache_claim?;
    let m = AttestationMessage::ClaimCache { claimant: *l.value(), now, work, programs: programs.clone(), claims };
    s.fraud_send("L claims the cache", &m, Some(l), None, &[], false, false, &mut rows).await?;

    let mut relay = Relay::at(&cp);
    let l1 = relay.next_on(relay.last, &[]);
    let mut lie = Run::hash(sealed, &blob(&l1)?);
    let l_steps = lie.run_to_end();
    let find = |run: &mut Run, from: u64, kind: StepKind| -> u64 {
        run.seek(from);
        while run.state().kind() != kind {
            run.advance();
        }
        run.step_index()
    };
    let t_hash_chunk = find(&mut lie, l_steps - 200, StepKind::HashScratchpad) + 10;
    let t_loop_end = find(&mut lie, 2_000_000, StepKind::LoopEnd);
    let forge_from = t_hash_chunk + 1;
    let forged_work = HeaderWork { r: [0; 32], steps: l_steps, cache: cache_claim, parent: None };
    let l1_claim = s.claim_header("L claims a forged header", l, &l1, &forged_work, &mut rows).await?;
    let c = s.challenge(w2, l1_claim, "W2 challenges L's header", &mut rows).await?;
    let a = s.challenge(w1, l1_claim, "W1 challenges L's header", &mut rows).await?;

    // C: a loop end, true; the programs go to the proof only.
    let mut side = Side { run: &mut lie, forge_from, target: t_loop_end, checkpoints: false };
    s.narrow(&c, l, w2, &mut side, &mut rows, "C (loop end)").await?;
    let out =
        s.private_step(private, &catalog, &c, l, &mut lie, Some((commit, programs)), "C: private one-step").await?;
    assert_eq!(out.0, Settlement::pay(*l.value(), BOND), "L wins C");
    proven.push(out.1);

    // A: L's first forged step, a hash chunk: its own witness convicts it.
    let mut side = Side { run: &mut lie, forge_from, target: forge_from - 1, checkpoints: false };
    s.narrow(&a, l, w1, &mut side, &mut rows, "A (hash chunk)").await?;
    let out = s.private_step(private, &catalog, &a, l, &mut lie, None, "A: private one-step").await?;
    let burnt = STAKE * u128::from(BURN_BPS) / 10_000;
    let expected = Settlement {
        payouts: vec![zxmr_monero::fraud::Payout { to: *w1.value(), amount: BOND + STAKE - burnt }],
        burnt,
    };
    assert_eq!(out.0, expected, "W1 wins A, L is slashed");
    proven.push(out.1);
    let stake = s.att_dry(|a| a.fraud().stake(l.value()).copied()).await?.0.ok_or(anyhow!("no stake"))?;
    println!("L's stake after A: {stake:?}");

    println!("\n| Message | Message bytes | Exec gas | Success |\n| --- | ---: | ---: | --- |");
    for (what, bytes, gas, ok) in &rows {
        println!("| {what} | {bytes} | {gas} | {ok} |");
    }
    crate::proven::print(&proven);
    Ok(())
}

impl Smoke {
    /// The claimant's last move on `id` (one step left) as a
    /// privacy-preserving transaction: `ProveStep` to `private`'s actor under
    /// the attestation, its verdict settled publicly. Returns the
    /// settlement and the transaction's measurements.
    #[allow(clippy::too_many_arguments)]
    async fn private_step(
        &mut self,
        private: AccountId,
        catalog: &ProgramCatalog,
        id: &DisputeId,
        claimant: AccountId,
        run: &mut Run,
        programs: Option<(CacheCommit, Vec<u8>)>,
        what: &str,
    ) -> Result<(Settlement, Proven)> {
        let att = self.att;
        let d = self.dispute(id).await?;
        let witness = run.witness_at(d.lo);
        run.seek(d.lo);
        let kind = run.state().kind();
        let given = programs.as_ref().map(|(c, p)| (c, &p[..]));
        let verdict =
            StepVerdict::check(&RandomX, &d.lo_root, &witness, given).map_err(|e| anyhow!("{what}: {e:?}"))?;
        let now = now_ms()? - LAG;
        let (out, claims) = self.att_dry(|a| a.one_step_verdict(claimant.value(), id, &verdict, now)).await?;
        let paid = out.map_err(|e| anyhow!("{what}: {e:?}"))?;
        let (witness_bytes, programs_bytes) = (witness.len(), programs.as_ref().map_or(0, |(_, p)| p.len()));
        let m = AttestationMessage::ProveStep {
            caller: *claimant.value(),
            now,
            dispute: *id,
            from: d.lo_root,
            witness,
            programs,
            claims,
        };
        let verdict_bytes = {
            let AttestationMessage::ProveStep { caller, now, dispute, claims, .. } = &m else { unreachable!() };
            borsh::to_vec(&AttestationMessage::StepVerdict {
                caller: *caller,
                now: *now,
                dispute: *dispute,
                verdict,
                claims: claims.clone(),
            })?
            .len()
        };

        // The private root, the claimant signing as its actor, the root and
        // its records, the vault and whoever it pays.
        let vault = AccountId::new(state_account(att.value()));
        let public = |a: AccountId| AccountIdentity::PublicNoSign(a);
        let mut mentions: Vec<AccountMention> = vec![
            AccountIdentity::PrivateOwned(private).select_program_actor_state(att),
            AccountIdentity::Public(claimant).select_program_actor_state(att),
            public(vault).select_program_actor_state(att),
        ];
        for c in m.claims().unwrap_or_default() {
            mentions.push(public(AccountId::new(record_account(att.value(), &c.key))).select_program_actor_state(att));
        }
        mentions.push(public(vault).balance());
        for p in &paid.payouts {
            mentions.push(public(AccountId::new(p.to)).balance());
        }
        if paid.burnt > 0 {
            let sink = AccountId::new(burn_account(att.value()));
            mentions.push(if self.native_balance(sink).await? == 0 {
                AccountIdentity::PublicPda { program: att, seed: PdaSeed::new(burn_seed()) }.balance()
            } else {
                public(sink).balance()
            });
        }

        let message = borsh::to_vec(&m)?;
        println!(
            "{what} at {} ({kind:?}): witness {witness_bytes} bytes, programs {programs_bytes} bytes, \
             verdict message {verdict_bytes} bytes",
            d.lo
        );
        let p = self.send_private(&format!("{what} ({kind:?})"), mentions, message, catalog).await?;
        Ok((paid, p))
    }
}
