//! A *state attestation*: the light client a market trusts for Monero chain
//! state, with everything a market needs to judge it.
//!
//! An [`Attestation`] is a [`HeaderChain`] plus:
//!
//! * its [`AttestationConfig`], fixed when it starts and published with its
//!   hash ([`AttestationConfig::hash`], the chain's
//!   [`ChainView::attestation`]): the network, the checkpoint, the fork
//!   bound, the retention, the proof-of-work mode and the clock;
//! * its [`StallHistory`]: when its tip last advanced, and how far behind it
//!   had fallen each time it caught up, so a bridge can push back deadlines
//!   that wait for Monero evidence while nobody could have shown it.
//!
//! In [`PowMode::FraudProof`] headers come in as claims, pending until a
//! challenge window passes, and only final headers reach the chain: see
//! [`crate::fraud`].
//!
//! On LEZ an attestation runs as a program of its own (`program/` in this
//! repository): anyone submits headers, the heaviest chain wins, and a
//! bridge reads its state, checked, for the markets that name it. Its small
//! state, the [`AttestationHead`], is the program's root; the chain's records
//! are actors of their own.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::{
    block::InclusionProof,
    chain::{BlockStatus, ChainHead, ChainView, CheckpointEntry, HeaderChain, Inclusion, PowVerifier, KEEP_HEADERS},
    fraud::{FraudProofParams, FraudState},
    keys::Network,
    store::{Misses, Partial, StoreError, StoredChange},
    util::keccak256,
    Error, Hash,
};

/// How an attestation checks the proof of work of the headers it accepts,
/// fixed when it is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub enum PowMode {
    /// **Not checked.** Anyone can forge a chain heavier than Monero's, with
    /// whatever transactions they like in it: a market trusting such an
    /// attestation is secured by nothing. For devnets only.
    Unchecked,
    /// **Optimistic, with fraud proofs** ([`crate::fraud`]): a header is
    /// claimed with its RandomX hash on a bond, stays pending through a
    /// challenge window, and a dispute settles it by bisecting the RandomX
    /// run down to one step of the step machine these parameters name.
    /// Only final headers reach the chain markets read. Secure while one
    /// honest watcher is online for every window and LEZ includes its moves.
    FraudProof(FraudProofParams),
}

/// As a verifier, a mode accepts every proof of work if `Unchecked`, and
/// none if `FraudProof`: there headers are claimed, never submitted.
impl PowVerifier for PowMode {
    fn verify(&self, _seed_hash: &Hash, _pow_blob: &[u8], _difficulty: u128) -> bool {
        match self {
            PowMode::Unchecked => true,
            PowMode::FraudProof(_) => false,
        }
    }
}

/// The block an attestation starts from: the last of its checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct CheckpointRef {
    /// Its height.
    pub height: u64,
    /// Its hash.
    pub hash: Hash,
    /// The chain's cumulative difficulty up to and including it.
    pub cumulative_difficulty: u128,
}

/// An attestation's fixed parameters: what a curator checks before naming
/// it, and what a market commits to by its hash ([`AttestationConfig::hash`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct AttestationConfig {
    /// The Monero network followed.
    pub network: Network,
    /// The checkpoint's last block, from which the chain grows.
    pub checkpoint: CheckpointRef,
    /// How far below the main tip a fork may start and still win: deeper
    /// reorganisations are never followed, and their blocks may be pruned.
    pub max_fork_depth: u64,
    /// Main-chain blocks below the tip whose transactions it can still place.
    pub retention: u64,
    /// How the proof of work is checked.
    pub pow: PowMode,
    /// Units per second of the clock its [`StallHistory`] counts in (1000
    /// for LEZ's milliseconds).
    pub second: u64,
}

impl AttestationConfig {
    /// The hash a market commits to: Keccak-256 of a domain tag and the
    /// config's borsh encoding.
    pub fn hash(&self) -> Hash {
        let mut data = Vec::with_capacity(96);
        data.extend_from_slice(b"Monero attestation config v1");
        data.extend_from_slice(&borsh::to_vec(self).expect("encodes"));
        keccak256(&data)
    }
}

/// Stalls remembered: the longest are kept.
pub const MAX_STALLS: usize = 32;

/// When an attestation's tip last advanced, and its stalls.
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct StallHistory {
    /// When (clock time) the tip last advanced, or the attestation started.
    pub advanced_at: u64,
    /// Its catch-ups, as `(when it caught up, how long it had been behind)`,
    /// latest last, each longer than every later one: enough to tell, for
    /// any lag, when it last caught up after falling further behind than
    /// that ([`StallHistory::caught_up_since`]). At most [`MAX_STALLS`].
    pub stalls: Vec<(u64, u64)>,
}

impl StallHistory {
    /// A history that starts at `now`.
    pub fn starting(now: u64) -> Self {
        StallHistory { advanced_at: now, stalls: Vec::new() }
    }

    /// Record that the tip moved from timestamp `before` to `after` (clock
    /// units) at `now`: if it had fallen `now - before` behind, it caught up
    /// now as far as any lag shorter than that is concerned.
    pub fn advance(&mut self, now: u64, before: u64, after: u64) {
        if after <= before {
            return;
        }
        self.advanced_at = now;
        let stalled = now.saturating_sub(before);
        if stalled == 0 {
            return;
        }
        while self.stalls.last().is_some_and(|&(_, s)| s <= stalled) {
            self.stalls.pop();
        }
        self.stalls.push((now, stalled));
        if self.stalls.len() > MAX_STALLS {
            self.stalls.remove(0);
        }
    }

    /// When the tip last caught up after falling more than `lag` behind, or 0.
    pub fn caught_up_since(&self, lag: u64) -> u64 {
        self.stalls.iter().rev().find(|&&(_, stalled)| stalled > lag).map_or(0, |&(at, _)| at)
    }
}

/// An attestation's small state, kept with every message: on LEZ, its root
/// actor's.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct AttestationHead {
    /// The light client's head: its tip and fork bound.
    pub chain: ChainHead,
    /// The fixed parameters.
    pub config: AttestationConfig,
    /// The tip's progress.
    pub stalls: StallHistory,
}

/// A light client with its config and stall history (see the module
/// documentation), and under [`PowMode::FraudProof`] its pending headers,
/// claims and disputes.
#[derive(Clone, Debug)]
pub struct Attestation {
    pub(crate) config: AttestationConfig,
    pub(crate) stalls: StallHistory,
    pub(crate) chain: HeaderChain,
    pub(crate) fraud: FraudState,
}

impl Attestation {
    /// Start on `network` from `checkpoint` (see
    /// [`HeaderChain::from_checkpoint_on`]) at clock time `now`, on a clock of
    /// `second` units per second, checking proofs of work as `pow` says
    /// (whose fraud-proof parameters, if any, must be valid).
    pub fn start(
        network: Network,
        checkpoint: &[CheckpointEntry],
        seeds: &[(u64, Hash)],
        max_fork_depth: u64,
        pow: PowMode,
        second: u64,
        now: u64,
    ) -> Result<Self, Error> {
        if let PowMode::FraudProof(p) = pow {
            p.validate()?;
        }
        let chain = HeaderChain::from_checkpoint_on(network, checkpoint, seeds, max_fork_depth)?;
        Ok(Self::from_chain(chain, pow, second, now))
    }

    /// An attestation of `chain` as it stands: its tip becomes the
    /// checkpoint, and its attestation id the config's hash.
    pub fn from_chain(chain: HeaderChain, pow: PowMode, second: u64, now: u64) -> Self {
        let head = chain.head();
        let config = AttestationConfig {
            network: head.network,
            checkpoint: CheckpointRef {
                height: head.tip.height,
                hash: head.tip.hash,
                cumulative_difficulty: head.tip.cumulative_difficulty,
            },
            max_fork_depth: head.max_fork_depth,
            retention: KEEP_HEADERS,
            pow,
            second: second.max(1),
        };
        let chain = chain.with_attestation(config.hash());
        Attestation { config, stalls: StallHistory::starting(now), chain, fraud: FraudState::new() }
    }

    /// An attestation over `chain` with `config` and `stalls`, as a tool or
    /// test that follows one keeps it: the chain's attestation id becomes
    /// the config's hash.
    pub fn from_parts(config: AttestationConfig, stalls: StallHistory, chain: HeaderChain) -> Self {
        let chain = chain.with_attestation(config.hash());
        Attestation { config, stalls, chain, fraud: FraudState::new() }
    }

    /// An attestation holding only `head`, its chain's records to be loaded
    /// (see [`crate::store`]).
    pub fn partial(head: AttestationHead) -> Self {
        Attestation {
            config: head.config,
            stalls: head.stalls,
            chain: HeaderChain::partial(head.chain),
            fraud: FraudState::partial(),
        }
    }

    /// The small state kept outside the records.
    pub fn head(&self) -> AttestationHead {
        AttestationHead { chain: self.chain.head(), config: self.config, stalls: self.stalls.clone() }
    }

    /// The records: written once when the attestation starts.
    pub fn records(&self) -> Vec<StoredChange> {
        let mut out = self.chain.records();
        self.fraud.records(&mut out);
        out
    }

    /// The fixed parameters.
    pub fn config(&self) -> &AttestationConfig {
        &self.config
    }

    /// The config's hash.
    pub fn config_hash(&self) -> Hash {
        self.chain.attestation()
    }

    /// The tip's progress.
    pub fn stalls(&self) -> &StallHistory {
        &self.stalls
    }

    /// The light client: final headers only.
    pub fn chain(&self) -> &HeaderChain {
        &self.chain
    }

    /// The tip's timestamp, in clock units.
    pub fn tip_time(&self) -> u64 {
        self.chain.tip().timestamp.saturating_mul(self.config.second)
    }

    /// Add a header (anyone may), checking its proof of work as the config
    /// says, at clock time `now`: a header more than
    /// [`crate::chain::FUTURE_TIME_LIMIT`] ahead of `now` is refused. If the
    /// tip advances, the stall history records it. Refused in
    /// [`PowMode::FraudProof`], where headers are claimed
    /// ([`Attestation::claim_header`]).
    pub fn submit_header(&mut self, header: &[u8], tx_root: &Hash, tx_count: u64, now: u64) -> Result<Hash, Error> {
        if self.config.pow != PowMode::Unchecked {
            return Err(Error::WrongPowMode);
        }
        let before = self.tip_time();
        let pow = self.config.pow;
        let hash = self.chain.submit_header_at(header, tx_root, tx_count, &pow, now / self.config.second)?;
        let after = self.tip_time();
        self.stalls.advance(now, before, after);
        Ok(hash)
    }

    /// Delete blocks of forks that start deeper than the fork bound (anyone
    /// may): see [`HeaderChain::prune_fork`].
    pub fn prune_fork(&mut self, blocks: &[Hash]) -> Result<u64, Error> {
        self.chain.prune_fork(blocks)
    }

    /// Forget the changes so far.
    pub fn settle(&mut self) {
        self.chain.settle();
        self.fraud.settle();
    }
}

impl Partial for Attestation {
    fn load(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<(), StoreError> {
        match key.split_first() {
            Some((&tag, k)) if crate::fraud::tags::contains(tag) => self.fraud.load(tag, k, value),
            _ => self.chain.load(key, value),
        }
    }

    fn misses(&self, out: &mut Misses) {
        self.chain.misses(out);
        self.fraud.misses(out);
    }

    fn make_strict(&mut self) {
        self.chain.make_strict();
        self.fraud.make_strict();
    }

    fn changes(&self, out: &mut Vec<StoredChange>) {
        self.chain.changes(out);
        self.fraud.changes(out);
    }
}

impl ChainView for Attestation {
    fn verify_inclusion(&self, tx_hash: &Hash, proof: &InclusionProof) -> Result<Inclusion, Error> {
        self.chain.verify_inclusion(tx_hash, proof)
    }

    fn block_status(&self, hash: &Hash) -> BlockStatus {
        self.chain.block_status(hash)
    }

    fn attestation(&self) -> Hash {
        self.chain.attestation()
    }

    fn network(&self) -> Network {
        self.config.network
    }

    fn max_fork_depth(&self) -> u64 {
        self.config.max_fork_depth
    }

    fn retention(&self) -> u64 {
        self.config.retention
    }

    fn pow(&self) -> PowMode {
        self.config.pow
    }
}
