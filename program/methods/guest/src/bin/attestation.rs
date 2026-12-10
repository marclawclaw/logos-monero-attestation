//! The zXMR state attestation program on LEZ: a Monero light client that
//! anyone extends, which bridge markets name as their source of Monero chain
//! state. Its root actor holds the tip, the published config and the stall
//! history; each light-client record is an actor of its own. See
//! `zxmr_attestation_types` for the messages, the state, and how another
//! program reads it (`Expect`).
//!
//! **The proof of work is not checked** ([`POW`]): this is a devnet
//! attestation. The mode is fixed here, at build time, and published in the
//! config every market commits to.
//!
//! A refused message panics: the transaction fails and changes nothing.

use lee_core::{
    account::{AccountId, Actor},
    program::{PdaSeed, ReceiveInput, Response, SyncMessage},
};
use zxmr_attestation_types::{
    applies, record_account, record_seed, state_seed, Attestation, AttestationHead, AttestationMessage, Checkpoint,
    Claim, PowMode, Write, MAX_CLOCK_SKEW,
};
use zxmr_monero::store::Partial;

/// How this build checks proofs of work: not at all.
const POW: PowMode = PowMode::Unchecked;

lee_core::actor_entrypoint!(handle_message);

fn handle_message(input: &ReceiveInput, message: AttestationMessage) -> Response {
    let program = input.receiver.program_account_id;
    let root_actor = Actor::new(AccountId::for_public_pda(&program, &PdaSeed::new(state_seed())), program);
    match message {
        AttestationMessage::Apply { key, expect, write } => {
            return record(input, root_actor, &key, expect, Some(write))
        }
        AttestationMessage::Check { key, value } => return record(input, root_actor, &key, value, None),
        _ => {}
    }
    assert_eq!(input.receiver, root_actor, "attestation: messages go to the program's root actor");
    match message {
        AttestationMessage::Initialize { checkpoint, now } => {
            assert!(input.pre_state.is_empty(), "attestation: already initialized");
            let checkpoint: Checkpoint = borsh::from_slice(&checkpoint).expect("attestation: checkpoint encoding");
            let att = checkpoint.start(POW, now).unwrap_or_else(|e| panic!("attestation: checkpoint: {e:?}"));
            let mut response = Response::set_state(borsh::to_vec(&att.head()).expect("encodes"));
            for (key, value) in att.records() {
                let write = value.map_or(Write::Delete, Write::Put);
                response = response.send(apply_message(program, key, None, write));
            }
            response.try_timestamp_window(now..now.saturating_add(MAX_CLOCK_SKEW)).expect("attestation: time window")
        }
        AttestationMessage::Submit { now, header, tx_root, tx_count, claims } => {
            let mut att = load(input, &claims);
            att.submit_header(&header, &tx_root, tx_count, now).unwrap_or_else(|e| panic!("attestation: {e:?}"));
            finish(program, &att, claims)
                .try_timestamp_window(now..now.saturating_add(MAX_CLOCK_SKEW))
                .expect("attestation: time window")
        }
        AttestationMessage::Prune { blocks, claims } => {
            let mut att = load(input, &claims);
            att.prune_fork(&blocks).unwrap_or_else(|e| panic!("attestation: {e:?}"));
            finish(program, &att, claims)
        }
        AttestationMessage::Expect { root, claims } => {
            assert!(!input.pre_state.is_empty(), "attestation: not initialized");
            assert_eq!(&root[..], &input.pre_state[..], "attestation: the root does not hold what was claimed");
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
        AttestationMessage::Apply { .. } | AttestationMessage::Check { .. } => unreachable!("handled above"),
    }
}

/// A strict partial attestation holding the claimed records.
fn load(input: &ReceiveInput, claims: &[Claim]) -> Attestation {
    assert!(!input.pre_state.is_empty(), "attestation: not initialized");
    let head: AttestationHead = borsh::from_slice(&input.pre_state).expect("attestation: root encoding");
    let mut att = Attestation::partial(head);
    for (i, c) in claims.iter().enumerate() {
        assert!(i == 0 || claims[i - 1].key < c.key, "attestation: claims must be in strictly increasing key order");
        att.load(&c.key, c.value.as_deref()).unwrap_or_else(|e| panic!("attestation: claim {i}: {e:?}"));
    }
    att.make_strict();
    att
}

/// The new root, and an `Apply` to every claimed record.
fn finish(program: AccountId, att: &Attestation, claims: Vec<Claim>) -> Response {
    let mut response = Response::set_state(borsh::to_vec(&att.head()).expect("encodes"));
    let mut changes = Vec::new();
    att.changes(&mut changes);
    let writes =
        applies(&claims, changes).unwrap_or_else(|k| panic!("attestation: changed record {k:02x?} not claimed"));
    for (key, expect, write) in writes {
        response = response.send(apply_message(program, key, expect, write));
    }
    response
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
