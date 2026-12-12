//! The Monero *state attestation* LEZ program: a Monero light client that
//! markets of the bridge name as their source of Monero chain state (see
//! `monero_lightclient::attestation`). This crate has its messages, state layout and
//! dry runs, and the account layout both it and the bridge program use. It
//! does not depend on LEZ (`lee_core`, risc0): accounts are plain 32-byte
//! ids, encoded as LEZ's `AccountId` is.
//!
//! # Actors
//!
//! Like the bridge, the program keeps its state in public PDAs of its own:
//!
//! * the *root*, seed [`STATE_SEED`] ([`state_account`]), holds the
//!   [`AttestationHead`]: the chain's tip and fork bound, the published
//!   [`AttestationConfig`], and the [`StallHistory`];
//! * each *record*, seed `SHA-256(key)` ([`record_account`]), holds one
//!   record of the light client: a header, a main-chain height, a fork
//!   block's branch, a seed, the difficulty window, an orphan marker.
//!
//! A message that changes the chain carries *claims* of the records it uses
//! ([`Claim`]), and the root sends each an [`AttestationMessage::Apply`] that
//! checks the claim and writes the new value, as the bridge's root does.
//!
//! # Submitting headers
//!
//! Anyone may [`AttestationMessage::Submit`] a header, and the heaviest chain
//! wins; anyone may [`AttestationMessage::Prune`] blocks of forks deeper than
//! the fork bound. A message carries `now` (LEZ milliseconds), as the
//! bridge's do: the header's timestamp may be at most two hours past it, and
//! the stall history records the tip's progress on that clock. The
//! transaction is valid only in blocks stamped in `[now, now + MAX_CLOCK_SKEW)`.
//!
//! # Reading it from another program
//!
//! A program reads the attestation's state the way the bridge's root reads
//! its own records: from claims, checked in the same transaction. It sends
//! the root an [`AttestationMessage::Expect`] with the root's bytes and the
//! records' claims; the root checks its own state and sends each record a
//! [`AttestationMessage::Check`], granting the record's seed so that a
//! record claimed absent, which has no account yet, is admitted. Any false
//! claim fails the transaction. Nothing is written.
//!
//! `Expect` reads the root exactly, so it holds only while no header joins
//! the chain: a transaction proven over minutes (a privacy-preserving one)
//! goes stale. A read that stays true as the chain grows, such as a
//! transaction's inclusion and a lower bound on its confirmations, can use
//! [`AttestationMessage::ExpectAtLeast`] instead: the config's hash, a
//! least tip height and main-chain blocks by height, checked live, and the
//! records' claims as `Expect` checks them ([`at_least_checks`]).
//!
//! # Relaying
//!
//! A relayer may claim several headers in one message
//! ([`AttestationMessage::ClaimHeaders`]), and anyone may finalize several
//! claims in one ([`AttestationMessage::FinalizeAll`]). Its stake record
//! ([`Stake`], at [`stake_key`]) counts the header claims it made and those
//! that added their block, and names the account it relays for, which it
//! sets with [`AttestationMessage::SetActsFor`]. Each header a finalizing
//! adds emits an event ([`HEADER_FINALIZED`], data the borsh of a
//! [`HeaderFinalized`]) naming the relayer and that account.
//!
//! # Fraud proofs
//!
//! In [`PowMode::FraudProof`] headers are not submitted but claimed by
//! staked relayers and final once no one has shown them false in time
//! (`monero_lightclient::fraud`; the design is `docs/fraud-proofs.md`). The disputes
//! run on the RandomX step machine (`monero_randomx::fraud::RandomX`), whose
//! id the config must name. The messages from [`AttestationMessage::Stake`]
//! on are this mode's; each carries the records it uses as claims, like
//! `Submit`.
//!
//! Stakes and bonds are in LEZ's native token, held by the program in the
//! native balance of its root PDA (the *vault*, [`vault_account`]):
//!
//! * `Stake` and `Challenge` move the config's stake or challenger bond from
//!   the party's own native balance to the vault: the party marks its
//!   native balance actor `(party, native token program)` as a signer, and
//!   the root lends that grant to a native `Transfer` (as LEZ's
//!   `sequencer_stake` program does).
//! * What a message pays out ([`monero_lightclient::fraud::Settlement`]) leaves the
//!   vault by `custody_transfer` under the root's seed, a native `Transfer`
//!   whose `Credit` to the payee is asynchronous: the transaction declares
//!   the payee's native balance actor, or the credit fails it.
//! * The burnt share of a slashed stake goes to the *burn sink*, the native
//!   balance of the program's PDA with seed [`BURN_SEED`]
//!   ([`burn_account`]). The program never sends the native token program a
//!   message under that seed, and no key exists for a PDA, so nothing can
//!   ever move those funds: they are out of supply, as LEZ's
//!   `sequencer_stake` slashes to a sink no one debits. A transaction that
//!   burns declares the sink's native actor and its actor under this
//!   program: the root admits the sink by sending that actor
//!   [`AttestationMessage::AdmitBurnSink`] under the seed (which keeps its
//!   empty state), so no `PublicAccountEvidence` is needed even before the
//!   sink exists.
//!
//! A party (relayer, challenger, the party to move in a dispute) signs as
//! its actor under this program, `(party, attestation program)`, as the
//! bridge's callers do. `Withdraw`, `Timeout`, `CloseDispute`, `Finalize`
//! and `DropClaim` are open to anyone.
//!
//! A message the attestation refuses (an [`monero_lightclient::Error`]) halts the
//! guest with exit code `1 +` the error's index, so the transaction fails
//! and pays only the cycles it ran; malformed messages and claims panic.
//!
//! # Fixed at deployment
//!
//! The proof-of-work mode ([`PowMode`]), network, checkpoint and fork bound
//! are fixed by [`AttestationMessage::Initialize`], which anyone may send
//! once: a deployer whose initialization was front-run deploys again, and
//! markets, which commit to the config's hash, see the difference. An
//! `Unchecked` attestation is a devnet's: the bridge refuses markets on it
//! unless built with `devnet`. The program has no admin and no upgrade path of its
//! own; deploy it immutable (LEZ's program loader `immutable` flag) and
//! publish its image id, which markets record as declared.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::{collections::BTreeMap, vec::Vec};

#[cfg(feature = "devnet")]
pub mod devnet;
#[cfg(feature = "loader")]
pub mod loader;

use borsh::{BorshDeserialize, BorshSerialize};
pub use monero_lightclient::attestation::{Attestation, AttestationConfig, AttestationHead, PowMode, StallHistory};
pub use monero_lightclient::fraud::{
    CacheCommit, CacheWork, ClaimId, ClaimState, ClaimedHeader, Closed, Dispute, DisputeId, Finalized,
    FraudProofParams, HeaderFinalized, HeaderWork, Party, PendingBlock, Root as StepRoot, Settlement, Stake,
    StakeStatus, StepVerdict, Work, WorkClaim, CACHE_CLAIMS,
};
use monero_lightclient::{
    chain::{tags as chain_tags, CheckpointEntry, HeaderChain},
    fraud::tags as fraud_tags,
    keys::Network,
    store::{StoredChange, StoredKey, Table},
    Error, Hash,
};

/// A LEZ account id: the 32 bytes of `lee_core::account::AccountId`, which
/// borsh encodes the same way.
pub type AccountId = [u8; 32];

/// The seed of the root actor's PDA.
pub const STATE_SEED: &str = "state";
/// The seed of the burn sink's PDA, whose native balance takes the burnt
/// share of slashed stakes and which the program never spends from.
pub const BURN_SEED: &str = "burn";
/// Time units per second of LEZ timestamps (milliseconds).
pub const CLOCK_UNITS_PER_SECOND: u64 = 1000;
/// How long after a message's `now` its transaction stays valid, in
/// milliseconds: the most a caller can understate the time by.
pub const MAX_CLOCK_SKEW: u64 = 120_000;

/// How long after its `now` a [`AttestationMessage::StepVerdict`]'s
/// transaction stays valid, in milliseconds: long enough to prove the step
/// in a privacy-preserving transaction (minutes on a laptop CPU). A mover can
/// understate the time by this much, so a response window must be far
/// longer; and the mover must still land the verdict before anyone times
/// it out, so it starts proving at least its proving time before the
/// deadline.
pub const MAX_PROVING_SKEW: u64 = 3_600_000;

/// The attestation program's messages, borsh-encoded: the tag byte is the
/// variant index.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum AttestationMessage {
    /// Start the light client, once, from `checkpoint` (borsh of
    /// [`Checkpoint`]) at LEZ time `now`, checking proofs of work as `pow`
    /// says (a `FraudProof` config must name the RandomX step machine).
    /// Anyone may send it. The transaction declares the root, with the root
    /// PDA's evidence, and the accounts of [`Attestation::records`] of the
    /// new state.
    Initialize {
        /// Borsh of a [`Checkpoint`].
        checkpoint: Vec<u8>,
        /// The current LEZ time (milliseconds), as in `Submit`.
        now: u64,
        /// How proofs of work are checked.
        pow: PowMode,
    },
    /// Add a Monero block header (anyone), given its transaction tree's root
    /// and count, at LEZ time `now`, on the records claimed. `Unchecked`
    /// mode only.
    Submit {
        /// The current LEZ time (milliseconds); the transaction is valid only
        /// in blocks stamped in `[now, now + MAX_CLOCK_SKEW)`.
        now: u64,
        /// The serialized block header.
        header: Vec<u8>,
        /// The root of the block's transaction tree.
        tx_root: Hash,
        /// The block's transaction count, coinbase included.
        tx_count: u64,
        /// The records the header uses, in key order.
        claims: Vec<Claim>,
    },
    /// Delete blocks of forks that start deeper than the fork bound
    /// (anyone), leaving orphan markers, on the records claimed.
    Prune {
        /// The blocks.
        blocks: Vec<Hash>,
        /// The records the pruning uses, in key order.
        claims: Vec<Claim>,
    },
    /// From anyone, to the root: check the root holds `root` and each
    /// record holds its claim; change nothing.
    Expect {
        /// The root's state (borsh of [`AttestationHead`]).
        root: Vec<u8>,
        /// Records, in strictly increasing key order.
        claims: Vec<Claim>,
    },
    /// From the root to a record, in the same transaction: check the record
    /// holds `expect` and write it. Refused from anyone else.
    Apply {
        /// The record's stored key.
        key: StoredKey,
        /// What it holds (`None`: nothing).
        expect: Option<Vec<u8>>,
        /// What to do with it.
        write: Write,
    },
    /// From the root to a record, for an `Expect`: check the record holds
    /// `value` (`None`: nothing). Refused from anyone else.
    Check {
        /// The record's stored key.
        key: StoredKey,
        /// What it holds.
        value: Option<Vec<u8>>,
    },
    /// Stake (`relayer`, signing) the config's stake, from its native
    /// balance (its native actor signing too) into the vault: it may then
    /// claim.
    Stake {
        /// The relayer.
        relayer: AccountId,
        /// The current LEZ time (milliseconds), as in `Submit`.
        now: u64,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Stop claiming (`relayer`, signing): the stake may be withdrawn after
    /// the config's delay, once no claim of the relayer's is pending.
    Unstake {
        /// The relayer.
        relayer: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Pay an unstaked relayer its stake back (anyone), to its native
    /// balance.
    Withdraw {
        /// The relayer.
        relayer: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Claim (`claimant`, staked, signing) that the cache part from a seed
    /// key ends with a commitment, storing the cache's superscalar programs
    /// (borsh of the eight `monero_randomx::superscalar::Program`s), which
    /// must be those the commitment names.
    ClaimCache {
        /// The claimant.
        claimant: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The seed key, commitment and steps.
        work: CacheWork,
        /// The programs.
        programs: Vec<u8>,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Claim (`claimant`, staked, signing) a header, given its transaction
    /// tree's root and count, with its RandomX result and the claims it
    /// relies on.
    ClaimHeader {
        /// The claimant.
        claimant: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The serialized block header.
        header: Vec<u8>,
        /// The root of the block's transaction tree.
        tx_root: Hash,
        /// The block's transaction count, coinbase included.
        tx_count: u64,
        /// `R`, the hash part's steps, the cache claim and the parent's claim.
        work: HeaderWork,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Challenge a pending claim (`challenger`, signing), on the config's
    /// challenger bond, from its native balance (its native actor signing
    /// too) into the vault. The dispute's id is `(claim, challenger)`.
    Challenge {
        /// The challenger.
        challenger: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The claim.
        claim: ClaimId,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// The claimant's move (`caller`, signing): the roots at the inner
    /// split points of the disputed range.
    Bisect {
        /// The claimant.
        caller: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The dispute.
        dispute: DisputeId,
        /// The roots.
        roots: Vec<StepRoot>,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// The challenger's move (`caller`, signing): the part it disputes.
    Choose {
        /// The challenger.
        caller: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The dispute.
        dispute: DisputeId,
        /// The part's index.
        index: u64,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// The claimant's last move (`caller`, signing) on a range of one step:
    /// the step's witness, checked by the step machine; the dispute is
    /// settled by what it gives.
    OneStep {
        /// The claimant.
        caller: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The dispute.
        dispute: DisputeId,
        /// Borsh of a `monero_randomx::Witness`.
        witness: Vec<u8>,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Give up a dispute (`caller`, the party to move, signing).
    Concede {
        /// The party giving up.
        caller: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The dispute.
        dispute: DisputeId,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Settle a dispute whose party to move let its deadline pass (anyone).
    Timeout {
        /// The current LEZ time (milliseconds); the transaction is valid
        /// only from it on, so it cannot be early.
        now: u64,
        /// The dispute.
        dispute: DisputeId,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Close a dispute on a claim that was closed meanwhile, returning the
    /// challenger's bond (anyone).
    CloseDispute {
        /// The dispute.
        dispute: DisputeId,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Make a claim final once its challenge window ran out with no dispute
    /// open (anyone); a header joins the chain.
    Finalize {
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The claim.
        claim: ClaimId,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Drop a pending claim that relies on a rejected claim, or whose
    /// claimant was slashed (anyone).
    DropClaim {
        /// The claim.
        claim: ClaimId,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// The claimant's last move with the step checked off the root: sent to
    /// an actor of this program other than the root, normally the caller's
    /// own private actor in a privacy-preserving transaction, which checks
    /// the step ([`StepVerdict::check`], RandomX) and sends the root a
    /// [`AttestationMessage::StepVerdict`] with the other fields, lending
    /// the caller's grant. The step's cycles are then the prover's, not
    /// metered, and the witness never reaches the chain.
    ProveStep {
        /// The claimant; signs as its actor under the program.
        caller: AccountId,
        /// The current LEZ time (milliseconds) when the proof is made: the
        /// verdict's transaction is valid until [`MAX_PROVING_SKEW`] after.
        now: u64,
        /// The dispute.
        dispute: DisputeId,
        /// The dispute's agreed root, which the step starts from.
        from: StepRoot,
        /// Borsh of a `monero_randomx::Witness`.
        witness: Vec<u8>,
        /// For a step that reads the cache's programs (a loop end): the cache
        /// claim's commitments and the programs, checked against them.
        programs: Option<(CacheCommit, Vec<u8>)>,
        /// The records the root's settlement uses, in key order.
        claims: Vec<Claim>,
    },
    /// A step checked by an actor of this program ([`AttestationMessage::ProveStep`]):
    /// settles the dispute as `OneStep` would. The root takes it only from an
    /// actor of its own program, never from the transaction's author.
    StepVerdict {
        /// The claimant (its grant lent by the sender).
        caller: AccountId,
        /// The LEZ time (milliseconds) the proof was made at.
        now: u64,
        /// The dispute.
        dispute: DisputeId,
        /// What the step gave.
        verdict: StepVerdict,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Name (`relayer`, staked, signing) the account it relays for, or
    /// none: kept in its stake record for other programs to read. Refused
    /// if it has no stake, or was slashed.
    SetActsFor {
        /// The relayer.
        relayer: AccountId,
        /// The account, opaque to the attestation.
        acts_for: Option<AccountId>,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Claim several headers (`claimant`, staked, signing), each as
    /// `ClaimHeader` would, in turn: a header may name an earlier one's
    /// claim as its parent (its id is `claim_id` of the claimant, the work
    /// and the steps, known beforehand). Refused whole if empty or if any
    /// is.
    ClaimHeaders {
        /// The claimant.
        claimant: AccountId,
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The headers, parents first.
        headers: Vec<ClaimedHeader>,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// Finalize several claims (anyone), each as `Finalize` would, in turn.
    /// Refused whole if empty or if any is.
    FinalizeAll {
        /// The current LEZ time (milliseconds).
        now: u64,
        /// The claims, parents first.
        ids: Vec<ClaimId>,
        /// The records used, in key order.
        claims: Vec<Claim>,
    },
    /// From anyone, to the root: as `Expect`, for a read that stays true as
    /// the chain grows, checked against the live root: its config hash is
    /// `config`, its tip at least `min_tip_height` high (else refused,
    /// `TipTooLow`), each of `main` a block on its main chain at that height
    /// (the main index's record holds it), and each record holds its claim.
    /// Change nothing. Only what these fix may be read: never the clock, the
    /// stall history or the tip's hash. See [`at_least_checks`].
    ExpectAtLeast {
        /// The attestation's config hash.
        config: Hash,
        /// The lowest tip height the read holds at: the tip of the root it
        /// was made on.
        min_tip_height: u64,
        /// Main-chain blocks the read relies on, as `(height, hash)`.
        main: Vec<(u64, Hash)>,
        /// Records, in strictly increasing key order.
        claims: Vec<Claim>,
    },
    /// From the root alone, to the burn sink's actor under this program,
    /// under the sink's seed, before a burn: admits the sink's account (so a
    /// burn needs no `PublicAccountEvidence`) and keeps its empty state.
    AdmitBurnSink,
}

impl AttestationMessage {
    /// The records a message carries, if it carries any.
    pub fn claims(&self) -> Option<&[Claim]> {
        use AttestationMessage::*;
        match self {
            Initialize { .. } | Apply { .. } | Check { .. } | AdmitBurnSink => None,
            Submit { claims, .. }
            | Prune { claims, .. }
            | Expect { claims, .. }
            | Stake { claims, .. }
            | Unstake { claims, .. }
            | Withdraw { claims, .. }
            | ClaimCache { claims, .. }
            | ClaimHeader { claims, .. }
            | Challenge { claims, .. }
            | Bisect { claims, .. }
            | Choose { claims, .. }
            | OneStep { claims, .. }
            | Concede { claims, .. }
            | Timeout { claims, .. }
            | CloseDispute { claims, .. }
            | Finalize { claims, .. }
            | DropClaim { claims, .. }
            | ProveStep { claims, .. }
            | StepVerdict { claims, .. }
            | SetActsFor { claims, .. }
            | ClaimHeaders { claims, .. }
            | FinalizeAll { claims, .. }
            | ExpectAtLeast { claims, .. } => Some(claims),
        }
    }
}

/// The selector of the event a finalizing emits for each header it adds to
/// the chain: the first 8 bytes of `SHA-256("monero_attestation::HeaderFinalized")`.
/// Its data is the borsh of a [`HeaderFinalized`].
pub const HEADER_FINALIZED: [u8; 8] = [0x14, 0xc2, 0x9f, 0x28, 0x10, 0x6a, 0xad, 0xcb];

/// The stored key of the relayer `relayer`'s stake record ([`Stake`]).
pub fn stake_key(relayer: &AccountId) -> StoredKey {
    Table::<AccountId, Stake>::stored_key(fraud_tags::STAKE, relayer)
}

/// The stored key of the main index's record at `height`, which holds the
/// main-chain block's hash there.
pub fn main_key(height: u64) -> StoredKey {
    Table::<u64, Hash>::stored_key(chain_tags::MAIN, &height)
}

/// The stored key of the index of pending claims at `height`
/// ([`CACHE_CLAIMS`] for cache claims), which holds a `Vec<ClaimId>`.
pub fn claims_at_key(height: u64) -> StoredKey {
    Table::<u64, Vec<ClaimId>>::stored_key(fraud_tags::CLAIMS_AT, &height)
}

/// The stored key of claim `claim`'s record ([`WorkClaim`]).
pub fn claim_key(claim: &ClaimId) -> StoredKey {
    Table::<ClaimId, WorkClaim>::stored_key(fraud_tags::CLAIM, claim)
}

/// The stored key of the marker of a claim closed without becoming final
/// ([`Closed`]).
pub fn closed_key(claim: &ClaimId) -> StoredKey {
    Table::<ClaimId, Closed>::stored_key(fraud_tags::CLOSED, claim)
}

/// The stored key of the pending block `block`'s record ([`PendingBlock`]).
pub fn pending_key(block: &Hash) -> StoredKey {
    Table::<Hash, PendingBlock>::stored_key(fraud_tags::PENDING, block)
}

/// The stored key of dispute `id`'s record ([`Dispute`]).
pub fn dispute_key(id: &DisputeId) -> StoredKey {
    Table::<DisputeId, Dispute>::stored_key(fraud_tags::DISPUTE, id)
}

/// The stored key of the list of `claim`'s challengers with open disputes,
/// a `Vec<AccountId>`.
pub fn challengers_key(claim: &ClaimId) -> StoredKey {
    Table::<ClaimId, Vec<AccountId>>::stored_key(fraud_tags::CHALLENGERS, claim)
}

/// Why an [`AttestationMessage::ExpectAtLeast`] does not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtLeast {
    /// The attestation's config is another: a malformed read.
    WrongConfig,
    /// The claims are out of key order, or a named block's height has a
    /// claim saying otherwise: a malformed read.
    BadClaims,
    /// The read no longer holds, or not yet: the tip is too low
    /// ([`Error::TipTooLow`]), or a named block's height is past the tip or
    /// below the main index ([`Error::NotInMainChain`]).
    Refused(Error),
}

/// What an [`AttestationMessage::ExpectAtLeast`] checks, given the live
/// root `head`: the config hash and the tip height here, and the records'
/// checks to send, the claims with a check of the main index at each named
/// height merged in, in key order.
pub fn at_least_checks(
    head: &AttestationHead,
    config: &Hash,
    min_tip_height: u64,
    main: &[(u64, Hash)],
    claims: &[Claim],
) -> Result<Vec<Claim>, AtLeast> {
    if head.config.hash() != *config {
        return Err(AtLeast::WrongConfig);
    }
    let tip = head.chain.tip.height;
    if tip < min_tip_height {
        return Err(AtLeast::Refused(Error::TipTooLow));
    }
    if claims.windows(2).any(|w| w[0].key >= w[1].key) {
        return Err(AtLeast::BadClaims);
    }
    let mut checks: BTreeMap<StoredKey, Option<Vec<u8>>> =
        claims.iter().map(|c| (c.key.clone(), c.value.clone())).collect();
    for (height, hash) in main {
        if *height > tip || *height < head.chain.base {
            return Err(AtLeast::Refused(Error::NotInMainChain));
        }
        let value = Some(borsh::to_vec(hash).expect("encodes"));
        match checks.insert(main_key(*height), value.clone()) {
            Some(v) if v != value => return Err(AtLeast::BadClaims),
            _ => {}
        }
    }
    Ok(checks.into_iter().map(|(key, value)| Claim { key, value }).collect())
}

/// The [`AttestationMessage::ExpectAtLeast`] of a read made on `claims`
/// (an attestation's state as a dry run saw it) that relies on the main-chain
/// blocks `main`: the config hash and tip height of its root.
pub fn expect_at_least(claims: &AttestationClaims, main: Vec<(u64, Hash)>) -> Result<AttestationMessage, &'static str> {
    let head: AttestationHead = borsh::from_slice(&claims.root).map_err(|_| "attestation root encoding")?;
    Ok(AttestationMessage::ExpectAtLeast {
        config: head.config.hash(),
        min_tip_height: head.chain.tip.height,
        main,
        claims: claims.claims.clone(),
    })
}

impl AttestationMessage {
    /// The records whose accounts the message's transaction declares: its
    /// claims' and, for an `ExpectAtLeast`, the main index's at each named
    /// height, in key order. (`Initialize` declares the new state's
    /// records, [`Attestation::records`].)
    pub fn declared_records(&self) -> Vec<StoredKey> {
        let mut keys: Vec<StoredKey> = self.claims().unwrap_or_default().iter().map(|c| c.key.clone()).collect();
        if let AttestationMessage::ExpectAtLeast { main, .. } = self {
            keys.extend(main.iter().map(|(h, _)| main_key(*h)));
            keys.sort();
            keys.dedup();
        }
        keys
    }
}

/// A record a message uses: its stored key and the value the sender says it
/// holds (`None`: absent).
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Claim {
    /// The stored key.
    pub key: StoredKey,
    /// The stored value.
    pub value: Option<Vec<u8>>,
}

/// What an `Apply` does to a record.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Write {
    /// Leave it: it was only read.
    Keep,
    /// Store this value.
    Put(Vec<u8>),
    /// Remove it.
    Delete,
}

/// An attestation's state as another program reads it: the root's bytes and
/// the records it used, to be checked with an
/// [`AttestationMessage::Expect`].
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AttestationClaims {
    /// The root's state (borsh of [`AttestationHead`]).
    pub root: Vec<u8>,
    /// The records used, in strictly increasing key order.
    pub claims: Vec<Claim>,
}

impl AttestationClaims {
    /// The read-only attestation these claims describe, strict: a run on it
    /// that looks up a record not claimed fails. Fails on claims out of
    /// order or malformed.
    pub fn view(&self) -> Result<Attestation, &'static str> {
        use monero_lightclient::store::Partial;
        let head: AttestationHead = borsh::from_slice(&self.root).map_err(|_| "attestation root encoding")?;
        let mut view = Attestation::partial(head);
        for (i, c) in self.claims.iter().enumerate() {
            if i > 0 && self.claims[i - 1].key >= c.key {
                return Err("attestation claims must be in strictly increasing key order");
            }
            view.load(&c.key, c.value.as_deref()).map_err(|_| "attestation claim")?;
        }
        view.make_strict();
        Ok(view)
    }
}

/// The light client's starting point, as [`AttestationMessage::Initialize`]
/// carries it.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Checkpoint {
    /// At least 735 consecutive blocks, oldest first.
    pub entries: Vec<CheckpointEntry>,
    /// RandomX seed blocks below the checkpoint the next headers need.
    pub seeds: Vec<(u64, Hash)>,
    /// How far below the main tip a fork may start; deeper forks are
    /// refused and anyone may prune them.
    pub max_fork_depth: u64,
    /// The Monero network the blocks are on.
    pub network: Network,
}

impl Checkpoint {
    /// The bare light client it starts.
    pub fn chain(&self) -> Result<HeaderChain, monero_lightclient::Error> {
        HeaderChain::from_checkpoint_on(self.network, &self.entries, &self.seeds, self.max_fork_depth)
    }

    /// The attestation it starts at LEZ time `now`, checking proofs of work
    /// as `pow` says, on LEZ's millisecond clock.
    pub fn start(&self, pow: PowMode, now: u64) -> Result<Attestation, monero_lightclient::Error> {
        Attestation::start(
            self.network,
            &self.entries,
            &self.seeds,
            self.max_fork_depth,
            pow,
            CLOCK_UNITS_PER_SECOND,
            now,
        )
    }
}

/// One record's `Apply`: its key, what it must hold, and what to write.
pub type Apply = (StoredKey, Option<Vec<u8>>, Write);

/// What a message did to the records it claimed, given the run's `changes`:
/// one `Apply` per claim, as `(key, expect, write)`, in claim order. Fails
/// with the key of a record changed but not claimed.
pub fn applies(claims: &[Claim], changes: Vec<StoredChange>) -> Result<Vec<Apply>, StoredKey> {
    let mut changes: BTreeMap<StoredKey, Option<Vec<u8>>> = changes.into_iter().collect();
    let mut out = Vec::with_capacity(claims.len());
    for c in claims {
        let write = match changes.remove(&c.key) {
            None => Write::Keep,
            Some(Some(v)) => Write::Put(v),
            Some(None) => Write::Delete,
        };
        out.push((c.key.clone(), c.value.clone(), write));
    }
    match changes.into_keys().next() {
        Some(k) => Err(k),
        None => Ok(out),
    }
}

/// A client's dry run of `f` on the attestation whose root is `head`,
/// fetching records with `fetch` as the run asks for them: what `f`
/// returned, the attestation as `f` left it, and the claims a message
/// running `f` must carry.
#[cfg(feature = "std")]
pub fn dry_run<T, E>(
    head: &AttestationHead,
    fetch: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>, E>,
    f: impl FnMut(&mut Attestation) -> T,
) -> Result<(T, Attestation, Vec<Claim>), monero_lightclient::store::RunError<E>> {
    let (out, att, used) = monero_lightclient::store::run_loading(|| Attestation::partial(head.clone()), fetch, f)?;
    Ok((out, att, used.into_iter().map(|(key, value)| Claim { key, value }).collect()))
}

/// The account of a public PDA of the program at `program_account` with
/// `seed`: `SHA-256("/LEE/v0.2/AccountId/PDA/" ‖ 8 zero bytes ‖
/// program_account ‖ seed)`.
pub fn pda(program_account: &[u8; 32], seed: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut prefix = [0u8; 32];
    prefix[..24].copy_from_slice(b"/LEE/v0.2/AccountId/PDA/");
    let mut h = Sha256::new();
    h.update(prefix);
    h.update(program_account);
    h.update(seed);
    h.finalize().into()
}

/// The root actor's account: the program's public PDA with seed
/// [`STATE_SEED`] (zero-padded to 32 bytes).
pub fn state_account(program_account: &[u8; 32]) -> [u8; 32] {
    pda(program_account, &state_seed())
}

/// The state seed as LEZ's `PdaSeed` bytes.
pub fn state_seed() -> [u8; 32] {
    padded_seed(STATE_SEED)
}

/// The vault: the account whose native balance holds the stakes and bonds,
/// the root's ([`state_account`]).
pub fn vault_account(program_account: &[u8; 32]) -> [u8; 32] {
    state_account(program_account)
}

/// The burn seed as LEZ's `PdaSeed` bytes.
pub fn burn_seed() -> [u8; 32] {
    padded_seed(BURN_SEED)
}

/// The burn sink: the program's PDA with seed [`BURN_SEED`], whose native
/// balance nothing can spend.
pub fn burn_account(program_account: &[u8; 32]) -> [u8; 32] {
    pda(program_account, &burn_seed())
}

fn padded_seed(s: &str) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..s.len()].copy_from_slice(s.as_bytes());
    seed
}

/// The PDA seed of the record with stored key `key`: `SHA-256(key)`.
pub fn record_seed(key: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(key).into()
}

/// The account of the record with stored key `key`.
pub fn record_account(program_account: &[u8; 32], key: &[u8]) -> [u8; 32] {
    pda(program_account, &record_seed(key))
}

/// Whether a stored key is one of the light client's records (tags below
/// 0x10, see `monero_lightclient::chain::tags`) rather than the bridge's.
pub fn is_chain_key(key: &[u8]) -> bool {
    key.first().is_some_and(|t| *t < 0x10)
}
