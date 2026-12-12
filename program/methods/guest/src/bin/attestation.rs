//! The Monero state attestation program on LEZ: a Monero light client that
//! anyone extends, which other programs (zXMR's bridge markets, say) name as
//! their source of Monero chain state. Its root actor holds the tip, the published config and the stall
//! history; each light-client record is an actor of its own. See
//! `monero_attestation_types` for the messages, the state, the native-token
//! vault and burn sink, and how another program reads it (`Expect`, or
//! `ExpectAtLeast` for a read that must outlive the next header).
//!
//! The proof-of-work mode is chosen at `Initialize` and published in the
//! config every market commits to. `Unchecked` (a devnet's) takes headers
//! by `Submit`; `FraudProof` takes them as claims of staked relayers
//! (`ClaimHeader`, or several in one `ClaimHeaders`), disputed on the
//! RandomX step machine. Each header a `Finalize` or `FinalizeAll` adds to
//! the chain emits a `HEADER_FINALIZED` event naming its relayer and the
//! account the relayer says it relays for (`SetActsFor`).
//!
//! A message the attestation refuses halts the guest with a non-zero exit
//! code (`1 +` the `monero_lightclient::Error`'s index), so the transaction fails,
//! changes nothing and pays only the cycles it ran; a malformed message,
//! claim or record panics.

use lee_core::{
    account::{AccountId, Actor},
    native_token::{self, custody_transfer},
    program::{PdaSeed, ProgramEvent, ReceiveInput, Response, SyncMessage},
};
use monero_attestation_types::{
    applies, at_least_checks, burn_account, burn_seed, record_account, record_seed, state_seed, AtLeast, Attestation,
    AttestationHead, AttestationMessage, CacheCommit, Checkpoint, Claim, DisputeId, Finalized, PowMode, Settlement,
    StepRoot, StepVerdict, Write, HEADER_FINALIZED, MAX_CLOCK_SKEW, MAX_PROVING_SKEW,
};
use monero_lightclient::{fraud::StepMachine, store::Partial, Error};
use monero_randomx::fraud::RandomX;
use risc0_zkvm::guest::env;

lee_core::actor_entrypoint!(handle_message);

fn handle_message(input: &ReceiveInput, message: AttestationMessage) -> Response {
    let program = input.receiver.program_account_id;
    let root_actor = Actor::new(AccountId::for_public_pda(&program, &PdaSeed::new(state_seed())), program);
    match message {
        AttestationMessage::Apply { key, expect, write } => {
            return record(input, root_actor, &key, expect, Some(write))
        }
        AttestationMessage::Check { key, value } => return record(input, root_actor, &key, value, None),
        AttestationMessage::Initialize { .. } if input.receiver != root_actor => {
            // Sent to a signer's own actor, which the transaction admits, the
            // message goes on to the root by naming its seed: the root, with
            // no account yet, is admitted by that, as each record is, so a
            // sender that cannot attach the root PDA's evidence (the Logos
            // core module's generic send) initializes the attestation.
            return Response::keep_state()
                .send(SyncMessage::new(root_actor, &message).with_pda_seeds([PdaSeed::new(state_seed())]));
        }
        AttestationMessage::AdmitBurnSink => {
            assert_eq!(input.from, Some(root_actor), "attestation: the burn sink takes messages from the root alone");
            assert!(input.is_authorized(), "attestation: the root must name the burn sink's seed");
            let sink = burn_account(program.value());
            assert_eq!(*input.receiver.account_id.value(), sink, "attestation: not the burn sink");
            assert!(input.pre_state.is_empty(), "attestation: the burn sink holds no state");
            return Response::keep_state();
        }
        AttestationMessage::ProveStep { caller, now, dispute, from, witness, programs, claims } => {
            return prove_step(input, root_actor, caller, now, dispute, from, &witness, programs, claims)
        }
        _ => {}
    }
    assert_eq!(input.receiver, root_actor, "attestation: messages go to the program's root actor");
    let root = Root { input, program, vault: root_actor.account_id };
    use AttestationMessage as M;
    match message {
        M::Initialize { checkpoint, now, pow } => {
            assert!(input.pre_state.is_empty(), "attestation: already initialized");
            let checkpoint: Checkpoint = borsh::from_slice(&checkpoint).expect("attestation: checkpoint encoding");
            if let PowMode::FraudProof(p) = pow {
                if p.machine != RandomX.id() {
                    refuse(Error::WrongMachine);
                }
            }
            let att = checkpoint.start(pow, now).unwrap_or_else(|e| refuse(e));
            let mut response = Response::set_state(borsh::to_vec(&att.head()).expect("encodes"));
            for (key, value) in att.records() {
                let write = value.map_or(Write::Delete, Write::Put);
                response = response.send(apply_message(program, key, None, write));
            }
            within(response, now)
        }
        M::Submit { now, header, tx_root, tx_count, claims } => {
            let mut att = root.load(&claims);
            ok(att.submit_header(&header, &tx_root, tx_count, now));
            within(root.finish(&att, claims), now)
        }
        M::Prune { blocks, claims } => {
            let mut att = root.load(&claims);
            ok(att.prune_fork(&blocks));
            root.finish(&att, claims)
        }
        M::Expect { root: bytes, claims } => {
            assert!(!input.pre_state.is_empty(), "attestation: not initialized");
            assert_eq!(&bytes[..], &input.pre_state[..], "attestation: the root does not hold what was claimed");
            let mut response = Response::keep_state();
            for (i, c) in claims.iter().enumerate() {
                assert!(
                    i == 0 || claims[i - 1].key < c.key,
                    "attestation: claims must be in strictly increasing key order"
                );
                response = response.send(check_message(program, c.clone()));
            }
            response
        }
        M::ExpectAtLeast { config, min_tip_height, main, claims } => {
            assert!(!input.pre_state.is_empty(), "attestation: not initialized");
            let head: AttestationHead = borsh::from_slice(&input.pre_state).expect("attestation: root encoding");
            let checks = match at_least_checks(&head, &config, min_tip_height, &main, &claims) {
                Ok(checks) => checks,
                Err(AtLeast::Refused(e)) => refuse(e),
                Err(e) => panic!("attestation: {e:?}"),
            };
            let mut response = Response::keep_state();
            for c in checks {
                response = response.send(check_message(program, c));
            }
            response
        }
        M::Apply { .. } | M::Check { .. } | M::ProveStep { .. } | M::AdmitBurnSink => unreachable!("handled above"),

        M::Stake { relayer, now, claims } => {
            root.signer(relayer);
            let mut att = root.load(&claims);
            let amount = ok(att.stake(&relayer, now));
            let response = root.finish(&att, claims).send(root.deposit(relayer, amount));
            within(response, now)
        }
        M::Unstake { relayer, now, claims } => {
            root.signer(relayer);
            let mut att = root.load(&claims);
            ok(att.unstake(&relayer, now));
            within(root.finish(&att, claims), now)
        }
        M::Withdraw { relayer, now, claims } => {
            let mut att = root.load(&claims);
            let paid = ok(att.withdraw(&relayer, now));
            within(root.settle(root.finish(&att, claims), &paid), now)
        }
        M::ClaimCache { claimant, now, work, programs, claims } => {
            root.signer(claimant);
            let mut att = root.load(&claims);
            ok(att.claim_cache(&claimant, &work, &programs, &RandomX, now));
            within(root.finish(&att, claims), now)
        }
        M::ClaimHeader { claimant, now, header, tx_root, tx_count, work, claims } => {
            root.signer(claimant);
            let mut att = root.load(&claims);
            ok(att.claim_header(&claimant, &header, &tx_root, tx_count, &work, now));
            within(root.finish(&att, claims), now)
        }
        M::Challenge { challenger, now, claim, claims } => {
            root.signer(challenger);
            let mut att = root.load(&claims);
            ok(att.challenge(&challenger, &claim, &RandomX, now));
            let bond = ok(att.fraud_params()).challenger_bond;
            let response = root.finish(&att, claims).send(root.deposit(challenger, bond));
            within(response, now)
        }
        M::Bisect { caller, now, dispute, roots, claims } => {
            root.signer(caller);
            let mut att = root.load(&claims);
            ok(att.bisect(&caller, &dispute, roots, now));
            within(root.finish(&att, claims), now)
        }
        M::Choose { caller, now, dispute, index, claims } => {
            root.signer(caller);
            let mut att = root.load(&claims);
            ok(att.choose(&caller, &dispute, index, now));
            within(root.finish(&att, claims), now)
        }
        M::OneStep { caller, now, dispute, witness, claims } => {
            root.signer(caller);
            let mut att = root.load(&claims);
            let paid = ok(att.one_step(&caller, &dispute, &witness, &RandomX, now));
            within(root.settle(root.finish(&att, claims), &paid), now)
        }
        M::StepVerdict { caller, now, dispute, verdict, claims } => {
            // Only this program's code sends a verdict, and only after
            // checking the step (`prove_step`): on any of its actors, a
            // private one included, whose run the transaction's proof
            // attests, the program's image being claimed against the
            // program account's.
            let sender = input.from.expect("attestation: a verdict comes from an actor, not the author");
            assert!(
                sender.program_account_id == program && sender != root_actor,
                "attestation: a verdict comes from another actor of this program"
            );
            root.signer(caller);
            let mut att = root.load(&claims);
            let paid = ok(att.one_step_verdict(&caller, &dispute, &verdict, now));
            let response = root.settle(root.finish(&att, claims), &paid);
            response.try_timestamp_window(now..now.saturating_add(MAX_PROVING_SKEW)).expect("attestation: time window")
        }
        M::Concede { caller, now, dispute, claims } => {
            root.signer(caller);
            let mut att = root.load(&claims);
            let paid = ok(att.concede(&caller, &dispute, now));
            within(root.settle(root.finish(&att, claims), &paid), now)
        }
        M::Timeout { now, dispute, claims } => {
            let mut att = root.load(&claims);
            let paid = ok(att.timeout(&dispute, now));
            within(root.settle(root.finish(&att, claims), &paid), now)
        }
        M::CloseDispute { dispute, claims } => {
            let mut att = root.load(&claims);
            let paid = ok(att.close_dispute(&dispute));
            root.settle(root.finish(&att, claims), &paid)
        }
        M::Finalize { now, claim, claims } => {
            let mut att = root.load(&claims);
            let done = ok(att.finalize(&claim, now));
            within(announce(root.finish(&att, claims), &[done]), now)
        }
        M::FinalizeAll { now, ids, claims } => {
            let mut att = root.load(&claims);
            let done = ok(att.finalize_all(&ids, now));
            within(announce(root.finish(&att, claims), &done), now)
        }
        M::ClaimHeaders { claimant, now, headers, claims } => {
            root.signer(claimant);
            let mut att = root.load(&claims);
            ok(att.claim_headers(&claimant, &headers, now));
            within(root.finish(&att, claims), now)
        }
        M::SetActsFor { relayer, acts_for, claims } => {
            root.signer(relayer);
            let mut att = root.load(&claims);
            ok(att.set_acts_for(&relayer, acts_for));
            root.finish(&att, claims)
        }
        M::DropClaim { claim, claims } => {
            let mut att = root.load(&claims);
            ok(att.drop_claim(&claim));
            root.finish(&att, claims)
        }
    }
}

/// Check a dispute's last step on an actor other than the root (the
/// caller's private actor, in a privacy-preserving transaction: its cycles
/// are proven, not metered) and send the root the verdict, lending the
/// caller's grant. A refused step halts here: no verdict, so no proof.
#[allow(clippy::too_many_arguments)]
fn prove_step(
    input: &ReceiveInput,
    root: Actor,
    caller: [u8; 32],
    now: u64,
    dispute: DisputeId,
    from: StepRoot,
    witness: &[u8],
    programs: Option<(CacheCommit, Vec<u8>)>,
    claims: Vec<Claim>,
) -> Response {
    assert_ne!(input.receiver, root, "attestation: a step is proven off the root");
    let given = programs.as_ref().map(|(c, p)| (c, &p[..]));
    let verdict = ok(StepVerdict::check(&RandomX, &from, witness, given));
    let party = Actor::new(AccountId::new(caller), root.program_account_id);
    let message = AttestationMessage::StepVerdict { caller, now, dispute, verdict, claims };
    Response::keep_state().send(SyncMessage::new(root, &message).with_grants([party]))
}

/// An event for each header a finalizing added to the chain.
fn announce(mut response: Response, done: &[Finalized]) -> Response {
    for f in done {
        if let Finalized::Header(h) = f {
            let data = borsh::to_vec(h).expect("encodes");
            response = response.event(ProgramEvent { selector: HEADER_FINALIZED, data });
        }
    }
    response
}

/// Halt with the refusal `e`: exit code `1 +` its index, so the transaction
/// fails and pays only the cycles it ran (a panic pays the whole budget).
fn refuse(e: Error) -> ! {
    eprintln!("attestation: refused: {e:?}");
    env::exit(1 + e as u8)
}

fn ok<T>(r: Result<T, Error>) -> T {
    r.unwrap_or_else(|e| refuse(e))
}

/// The transaction is valid only in blocks stamped in
/// `[now, now + MAX_CLOCK_SKEW)`.
fn within(response: Response, now: u64) -> Response {
    response.try_timestamp_window(now..now.saturating_add(MAX_CLOCK_SKEW)).expect("attestation: time window")
}

/// The root actor handling a message.
struct Root<'a> {
    input: &'a ReceiveInput,
    program: AccountId,
    /// The vault: the root PDA's account, whose native balance holds stakes
    /// and bonds.
    vault: AccountId,
}

impl Root<'_> {
    /// `who` signed as its actor under this program.
    fn signer(&self, who: [u8; 32]) {
        let actor = Actor::new(AccountId::new(who), self.program);
        assert!(self.input.grants.contains(&actor), "attestation: the party must sign as its actor under the program");
    }

    /// A strict partial attestation holding the claimed records.
    fn load(&self, claims: &[Claim]) -> Attestation {
        assert!(!self.input.pre_state.is_empty(), "attestation: not initialized");
        let head: AttestationHead = borsh::from_slice(&self.input.pre_state).expect("attestation: root encoding");
        let mut att = Attestation::partial(head);
        for (i, c) in claims.iter().enumerate() {
            assert!(
                i == 0 || claims[i - 1].key < c.key,
                "attestation: claims must be in strictly increasing key order"
            );
            att.load(&c.key, c.value.as_deref()).unwrap_or_else(|e| panic!("attestation: claim {i}: {e:?}"));
        }
        att.make_strict();
        att
    }

    /// The new root, and an `Apply` to every claimed record.
    fn finish(&self, att: &Attestation, claims: Vec<Claim>) -> Response {
        let mut response = Response::set_state(borsh::to_vec(&att.head()).expect("encodes"));
        let mut changes = Vec::new();
        att.changes(&mut changes);
        let writes =
            applies(&claims, changes).unwrap_or_else(|k| panic!("attestation: changed record {k:02x?} not claimed"));
        for (key, expect, write) in writes {
            response = response.send(apply_message(self.program, key, expect, write));
        }
        response
    }

    /// `amount` from `from`'s native balance into the vault, on the grant
    /// `from`'s native actor gave by signing, which the root lends.
    fn deposit(&self, from: [u8; 32], amount: u128) -> SyncMessage {
        let funding = Actor::native_balance(AccountId::new(from));
        SyncMessage::new(funding, &native_token::Message::Transfer { to: self.vault, amount }).with_grants([funding])
    }

    /// The payouts out of the vault, and the burnt share to the burn sink.
    fn settle(&self, mut response: Response, paid: &Settlement) -> Response {
        let seed = PdaSeed::new(state_seed());
        for p in &paid.payouts {
            if p.amount > 0 {
                response = response.send(custody_transfer(self.vault, seed, AccountId::new(p.to), p.amount));
            }
        }
        if paid.burnt > 0 {
            let sink = AccountId::new(burn_account(self.program.value()));
            let admit = SyncMessage::new(Actor::new(sink, self.program), &AttestationMessage::AdmitBurnSink)
                .with_pda_seeds([PdaSeed::new(burn_seed())]);
            response = response.send(admit).send(custody_transfer(self.vault, seed, sink, paid.burnt));
        }
        response
    }
}

fn record_actor(program: AccountId, key: &[u8]) -> (Actor, PdaSeed) {
    let to = Actor::new(AccountId::new(record_account(program.value(), key)), program);
    (to, PdaSeed::new(record_seed(key)))
}

fn apply_message(program: AccountId, key: Vec<u8>, expect: Option<Vec<u8>>, write: Write) -> SyncMessage {
    let (to, seed) = record_actor(program, &key);
    SyncMessage::new(to, &AttestationMessage::Apply { key, expect, write }).with_pda_seeds([seed])
}

/// The root names the record's seed, so that a record claimed absent, with
/// no account yet, is admitted.
fn check_message(program: AccountId, claim: Claim) -> SyncMessage {
    let (to, seed) = record_actor(program, &claim.key);
    SyncMessage::new(to, &AttestationMessage::Check { key: claim.key, value: claim.value }).with_pda_seeds([seed])
}

/// A record checks it holds `expect`, on the root's word alone, and stores
/// `write` (`None`: a read-only check).
fn record(input: &ReceiveInput, root: Actor, key: &[u8], expect: Option<Vec<u8>>, write: Option<Write>) -> Response {
    assert_eq!(input.from, Some(root), "attestation: records take messages from the root alone");
    assert!(input.is_authorized(), "attestation: the root must name the record's seed");
    let program = input.receiver.program_account_id;
    assert_eq!(*input.receiver.account_id.value(), record_account(program.value(), key), "attestation: wrong record");
    let held: &[u8] = &input.pre_state;
    assert_eq!(expect.as_deref().unwrap_or(&[]), held, "attestation: record {key:02x?} does not hold what was claimed");
    match write {
        None | Some(Write::Keep) => Response::keep_state(),
        Some(Write::Put(v)) => Response::set_state(v),
        Some(Write::Delete) => Response::set_state(Vec::new()),
    }
}
