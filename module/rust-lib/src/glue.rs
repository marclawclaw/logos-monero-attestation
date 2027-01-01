//! Logos module glue for `monero_attestation_module` (Rust-first authoring).
//!
//! The builder derives the `.lidl` contract from the
//! [`MoneroAttestationModule`] trait. Every method returns a JSON string,
//! `{ "ok": true, "result": … }` or `{ "ok": false, "error": … }`, written
//! with [`crate::view`]: `u128`s as decimal strings, bytes (hashes,
//! accounts, headers) as hex.
//!
//! The adapters below implement [`Node`] and [`Lez`] with the generated
//! clients of `monero_node_module` and `lez_core`, and every call through
//! them is bounded ([`crate::guard`]): the SDK's call has the protocol's
//! timeout, and the guard answers an error to the caller at its own, whatever
//! the transport does (a lost reply, a replica that never comes), so no
//! thread of the module, and no lock or lane it holds, waits for good.
//!
//! **Concurrency: `"multi"`** (metadata.json). Every call runs on a thread of
//! its own, so a call that waits (on monerod, on LEZ) holds up no other.
//! Until v0.3.7 the module was `"single"`, the default: all its calls ran one
//! after another on the module's event loop, so `push_headers`, a call of
//! some thousand transactions, kept `headers` and every other call waiting
//! until it ended. What is shared between the calls is held only for a read
//! or a write of memory, never across a call to the node or to LEZ; what is
//! long is a job on a thread of its own ([`crate::jobs`]): `push_headers`
//! starts one and answers, `push_status` reads it, `push_cancel` stops it.
//!
//! On a `FraudProof` attestation a worker thread runs the duties
//! ([`crate::duties`]) every [`TICK`]: relaying (`autoRelay`), watching
//! (`autoWatch`), and the disputes the configured account is party to:
//! answered on its own only with `autoDefend` (off by default), else read,
//! for a person to answer (`awaiting`, `respond`). It never challenges: a
//! person does, through `challenge`. No transaction for a dispute is sent
//! without `autoDefend` or a person's call.
//!
//! Before anything is sent to the configured attestation, the module checks
//! the program deployed there ([`crate::program_check`]), once per
//! attestation and settings; until it passes, every send is refused with
//! the reason, which `program_check` reports.

// `Mutex` comes from the generated scaffold (`std::sync::Mutex`).
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, LazyLock,
    },
    time::Duration,
};

use serde_json::{json, Value};

use crate::{
    duties::{Duties, DutyEvent, DutyState, TickOut, Wait, WaitWhy},
    guard::{Guarded, Policy, Remote},
    inclusion::{self, signing, Wall, Watch},
    jobs::{self, Planned, PushJobs, PushKind, PushPolicy, ReadGate},
    program_check::{self, ProgramCheck},
    relaying::{self, AutoRelay, JobEnd, Refusal},
    view, Checkpoint, Config, Evidence, Lez, MoneroAttestation, Node, Result,
};
use monero_attestation_types::PowMode;

/// How often the worker runs the duties.
const TICK: Duration = Duration::from_secs(20);

pub trait MoneroAttestationModule: Send + Sync + 'static {
    /// Store the module's config: `{ network, account, attestation,
    /// autoRelay, autoDefend, autoWatch, batch }` (network
    /// `mainnet`|`stagenet`|`testnet`|`regtest`; `account`, the LEZ account
    /// that signs relayed headers, claims and dispute moves, and
    /// `attestation`, the program `relay` feeds and `attestation("")` reads,
    /// in hex, each may be empty; `autoRelay`: relay on its own (claim,
    /// finalize on a `FraudProof` attestation, submit on an `Unchecked`
    /// one); `autoDefend`: answer disputes on its own, defending the
    /// account's claims and playing the disputes it started, one
    /// transaction a move (off: the module only reads them, and a person
    /// answers: `awaiting`, `respond`); `autoWatch`: check every pending claim and announce
    /// forged ones (`fraud_detected`), never challenging on its own;
    /// `batch`: headers per `ClaimHeaders`, 0 for 8; `expectedImageId`: the
    /// attestation's image id in hex, for a devnet's own build, empty for
    /// the reviewed build the module ships with; `allowMutable`: accept a
    /// mutable attestation, for a devnet). An account the module signs with
    /// on its own is a hot wallet: it holds the stake at risk. The result is
    /// the attestation's `program_check`, or null if none is configured.
    fn configure(&self, config_json: String) -> String;
    /// The stored config.
    fn get_config(&self) -> String;
    /// Switch `autoDefend` (and nothing else of the config) and save it:
    /// whether the module answers disputes on its own. `{ autoDefend }`.
    fn set_auto_defend(&self, enabled: bool) -> String;
    /// Switch `autoRelay` (and nothing else of the config) and save it:
    /// whether the module relays on its own. `{ autoRelay }`. Allowed while
    /// a push runs (`push_headers`), on or off: the push is the one sender
    /// of headers while it runs (the duties' pass does not relay or finalize
    /// then), and with it on, the duties take over from the attestation's tip
    /// once the push has ended, whether done, failed or cancelled. Switching
    /// it off does not stop a push by hand (`push_cancel` does), but it stops
    /// a catch-up of `autoRelay`'s own (`push_status`'s `auto`) after the
    /// transaction in flight.
    fn set_auto_relay(&self, enabled: bool) -> String;
    /// Whether the configured attestation is the program this module sends
    /// to: `{ program, ok, code (ok|not_a_program|wrong_image_id|mutable|
    /// unreadable), reason, imageId, expected, expectedFrom
    /// (shipped|override), immutable, allowMutable }`, or null if none is
    /// configured. Checked once per attestation and settings (again while
    /// LEZ cannot be read); until it is `ok` the module sends nothing to it.
    fn program_check(&self) -> String;

    /// The node's height: its number of blocks.
    fn height(&self) -> String;
    /// The block at `height` on the node's main chain: `{ height, hash,
    /// header, txHashes, txRoot }`, the transaction hashes miner first.
    fn block(&self, height: u64) -> String;
    /// A transaction's inclusion evidence, from the node: the pruned
    /// transaction (`tx`), its place in its block (`inclusion`: header,
    /// transaction count and index, Merkle branch), `height`, `blockHash`,
    /// `confirmations` on the node, `borsh` (the whole as borsh, hex, for
    /// another module to decode) and, if an attestation is configured,
    /// `attested`: where that attestation places it (`{ blockHash, height,
    /// timestamp, confirmations }`), or null and `attestedError`.
    fn evidence(&self, txid: String) -> String;
    /// A light-client checkpoint ending at height `top`, to start an
    /// attestation program, refusing forks deeper than `max_fork_depth`
    /// blocks: its tip, and its borsh (hex), as the attestation program's
    /// `Initialize` carries it.
    fn checkpoint(&self, top: u64, max_fork_depth: u64) -> String;
    /// Start the configured attestation program, once, as the configured
    /// account (anyone may): from `checkpoint` (borsh, hex, as `checkpoint`
    /// gives it), or, if empty, from the node's tip (the last block, with
    /// 100 blocks' fork bound), with proofs of work checked as `pow` says:
    /// `unchecked` (a devnet's: nothing proves the headers) or a JSON
    /// `PowMode` (`{ "FraudProof": { … } }`). Refused until the program
    /// passes its check. `{ height, hash }`: the checkpoint's tip.
    fn initialize(&self, checkpoint: String, pow: String) -> String;

    /// An attestation program's root (`program` in hex, or empty for the
    /// configured one): its tip (`chain`), its published config and its
    /// stall history, with `program` and `configHash`, the hash a program
    /// reading it commits to, and, for the configured one, `programCheck`.
    fn attestation(&self, program: String) -> String;
    /// Where attestation `program` (hex, or empty for the configured one)
    /// places transaction `txid`: `{ blockHash, height, timestamp,
    /// confirmations }` as a program reading it would see them.
    fn place(&self, program: String, txid: String) -> String;
    /// Submit the block header at `height` to the configured attestation,
    /// as the configured account: `{ hash }`.
    fn submit_header(&self, height: u64) -> String;
    /// Submit up to `max_blocks` block headers the configured attestation
    /// program has not seen: `{ from, to }`, the heights sent. Answers when
    /// the last is in its block (a transaction a header: for more than a
    /// few, use `push_headers`, which is a job); other calls are not held up.
    /// Refused while a push runs.
    fn relay(&self, max_blocks: u64) -> String;
    /// A relayer's standing on attestation `program` (hex, or empty for the
    /// configured one): `relayer` in hex, or empty for the configured
    /// account. `{ relayer, staked: false }` if it has no stake, else also
    /// `amount` (string), `status` (`active`, `leaving` with `since`, or
    /// `slashed`), `pending` (claims), `claimed` and `finalized` (header
    /// claims made, and those whose finalizing added their block) and
    /// `actsFor` (the account it says it relays for, hex, or null).
    fn relayer(&self, program: String, relayer: String) -> String;
    /// Name the account the configured account relays for on the configured
    /// attestation (hex, or empty for none), as the configured account,
    /// which must be staked there: `{ actsFor }`.
    fn set_acts_for(&self, acts_for: String) -> String;

    /// What attestation `program` (hex, or empty for the configured one)
    /// holds at each height from `from` to `to` (at most 32): `[{ height,
    /// block: { hash, timestamp } | null (its main-chain block, if final),
    /// claims: [{ claim, hash, timestamp, relayer, ours, claimedAt,
    /// windowEndsAt, disputes }] }]`, the pending header claims there (a
    /// `FraudProof` attestation's; `ours`: the configured account's).
    /// Timestamps are the headers' (seconds); `claimedAt` and
    /// `windowEndsAt` the attestation's clock. Who relayed a final block is
    /// not kept: its claim record goes when it is finalized.
    fn headers(&self, program: String, from: u64, to: u64) -> String;
    /// Start pushing the node's headers the configured attestation lacks, up
    /// to `to_height` (capped at the node's tip), as the configured account,
    /// then stop: claimed in the config's batches on a `FraudProof`
    /// attestation (staked first: `stake`; the duties finalize them once
    /// their windows run), submitted on an `Unchecked` one. **A job, not a
    /// wait**: the push runs on a thread of its own and this answers at once
    /// (after at most a few seconds' reading of what is missing) with `{
    /// job, total, status }`: `total`, the headers it will push (null if
    /// the plan is not read yet), and the job's `push_status`. Poll
    /// `push_status`; `push_cancel` stops it. One push at a time: while one
    /// runs, this answers `{ ok: false, error: "a push is running", status }`.
    /// An error that stops it before its first transaction (not staked, the
    /// attestation not checked, `autoRelay` on: the module pushes headers on
    /// its own then) is this call's error; a later one is the status's
    /// `lastError`. `autoRelay` can be switched on while the push runs
    /// (`set_auto_relay`, `configure`): it takes over from the tip when the
    /// push has ended; the duties do not relay or finalize while it runs.
    /// While `autoRelay`'s own catch-up runs (`push_status`'s `auto` true)
    /// this answers `{ ok: false, error: "autoRelay is catching up on its
    /// own: its push is running …", status }`: it is the push already.
    fn push_headers(&self, to_height: u64) -> String;
    /// The push job's progress, from memory (it never waits for LEZ or the
    /// node, and answers while the push sends): `{ job, state (idle|
    /// planning|running|done|failed|cancelled), running, cancelling, total,
    /// sent, remaining, transactions, failed, lastError, startedAt,
    /// finishedAt, elapsedMs, rate, recentRate, etaMs, heightsDone: { from,
    /// to }, retry, retries, dutiesRunning, dutiesLastPassAt }`. `total`,
    /// `sent` and `remaining` count headers,
    /// `transactions` the header transactions sent (a batch is one),
    /// `failed` the transactions that failed (the push stops at the first),
    /// `rate` headers a second since the start, `recentRate` headers a
    /// second over the last 60 s (null until 3 transactions are sent and 10
    /// s have passed), `etaMs` the time left at the recent rate (null until
    /// there is one, and when the push does not run: the average since the
    /// start would only grow as a push slows),
    /// `heightsDone` the heights pushed so far, `[from, to)`; times are
    /// wall-clock ms. After the push ends, the last push's, until the next.
    /// `dutiesRunning`: the module's own duties are in a pass;
    /// `dutiesLastPassAt`: when the last ended (wall-clock ms, null before
    /// the first). `retry`: while the push waits to try again after a call
    /// to LEZ or the node that got no answer, `{ attempt, of, error,
    /// nextInMs }`, else null (`retries`: the tries made again so far); a
    /// push whose tries are spent ends as `failed` with `lastError`.
    ///
    /// **`auto`** (added in v0.3.11): true when the push (running, or the last
    /// one) is `autoRelay`'s own catch-up, started by the duties when the
    /// attestation lacks more than a batch (then it sends batch after batch,
    /// like a push by hand, `sent`, `total`, `recentRate` and `etaMs` as for
    /// one, and finalizes the claims whose windows ran between its
    /// transactions). **`autoRelay`** (added): what `autoRelay` is doing, from
    /// memory: `{ enabled, state, why, reason, error, behind, failures,
    /// nextInMs, held, at }`. `state`: `off`; `starting` (no pass yet);
    /// `level` (nothing behind, or within a batch); `relaying` (claiming a
    /// batch a pass, `behind` headers lacking); `catching_up` (the catch-up
    /// runs, `behind` is its `remaining`); `waiting` with `why` one of
    /// `no_account`, `no_attestation`, `wallet_closed`,
    /// `attestation_unreadable`, `program_refused`, `not_staked`,
    /// `stake_not_active`, `node_unreachable`, `manual_push` and `reason` its
    /// words; `retrying` (a catch-up failed: `error`, `failures`, and
    /// `nextInMs` until it tries again, 20 s doubling to 5 min). `why` is
    /// also `stopping` in `off` while a catch-up ends its transaction, and
    /// `catch_up_cancelled` in `relaying` after `push_cancel` stopped the
    /// catch-up (`held`: one batch a pass until `autoRelay` is switched off
    /// and on). `at`: wall-clock ms of what the state was found.
    ///
    /// **`autoRelay.finalize`** (since v0.3.14): whether the claims whose
    /// windows ran are being finalized, whatever the `state` (a relayer can be
    /// `level` or `relaying` and still finalize nothing). `null` while it
    /// works, or nothing is ready, or `autoRelay` is off; else `{ error,
    /// failures, since, waiting, batch }`: the last finalizing's `error` (the
    /// wallet's own words: `wallet FFI error 26` is its simulation running out
    /// of cycles, which the module meets by sending fewer claims, down to
    /// one, so it shows only when one claim alone is refused), `failures`
    /// passes in a row, `since` when the first failed (wall-clock ms),
    /// `waiting` claims that were ready, `batch` how many the next
    /// `FinalizeAll` holds. A view says headers are not being finalized, and
    /// why, when it is not null.
    fn push_status(&self) -> String;
    /// Stop the running push after the transaction in flight (the headers
    /// sent stay sent: a later `push_headers` goes on from them): `{
    /// cancelled, status }`, `cancelled` false if none was running. On
    /// `autoRelay`'s catch-up it stops it too, and `autoRelay` then claims one
    /// batch a pass until it is switched off and on.
    fn push_cancel(&self) -> String;
    /// A person is waiting for LEZ's wallet (choosing an account, say):
    /// start no header transaction for `ms` milliseconds, at most 30,000, so
    /// that `lez_core` is free for them; 0 ends it now. The transaction in
    /// flight ends as usual, and disputes are still answered. Call it again
    /// while the person waits. `push_status`'s `asideMs` says what is left.
    /// `{ asideMs }`.
    fn step_aside(&self, ms: u64) -> String;
    /// Stake the configured account on the configured `FraudProof`
    /// attestation: its stake moves from the account's native balance into
    /// the program's vault. `{ amount }`.
    fn stake(&self) -> String;
    /// Start leaving: no new claims; `withdraw` once the delay has run and
    /// no claim is pending.
    fn unstake(&self) -> String;
    /// Withdraw the configured account's stake: `{ amount }`.
    fn withdraw(&self) -> String;
    /// The pending claims of attestation `program` (hex, or empty for the
    /// configured one) the module finds wrong, checked against RandomX and
    /// the node: `[{ program, claimHash, kind (header|cache), height,
    /// blockHash, relayer, reason, challengeable, challengeClaim,
    /// windowEndsAt, challengeBond, challengers }]`. `reason`:
    /// `invalid_pow` (a forged RandomX hash) or `invalid_cache` (a forged
    /// cache), challengeable; `forged_cache` (relies on a forged cache
    /// claim: challenge `challengeClaim`); `not_on_main_chain` (a valid
    /// proof of work off the node's chain: no fraud proof shows it, the
    /// heavier chain and the fork bound handle it; not challengeable).
    fn suspicious_headers(&self, program: String) -> String;
    /// Challenge `claim` (hex) on the configured attestation (`program`,
    /// hex, or empty), as the configured account: posts the challenger's
    /// bond, refused unless the module finds the claim false. A person
    /// calls this, never the module on its own. From then on the module
    /// plays every round of the dispute itself if `autoDefend` is on; if
    /// not, the person answers each (`awaiting`, `respond`). A round
    /// missed (the module stopped, or `autoDefend` off, past a deadline)
    /// forfeits the bond. The dispute's status, as `dispute_status` gives
    /// it.
    fn challenge(&self, program: String, claim: String) -> String;
    /// The configured account's dispute on `claim` (hex) on attestation
    /// `program` (hex, or empty): `{ program, claim, challenger, role
    /// (challenger|claimant), outcome (open|won|lost|closed), rounds,
    /// roundsLeft, height, blockHash, reason, lo, hi, turn (ours|theirs),
    /// deadline, bond, note, move }`; `move` is the move it awaits from
    /// the account (`bisect`, `one_step`, `choose`, `claim_bond`,
    /// `claim_win`, `close`), or null.
    fn dispute_status(&self, program: String, claim: String) -> String;
    /// Every dispute the configured account is or was party to, as
    /// `dispute_status` gives each.
    fn disputes(&self) -> String;
    /// The open disputes that await a move from the configured account,
    /// as the last pass of the duties left them (every 20 s; `tick` runs
    /// one): `[{ ...dispute_status, move, deadline, now, timeLeft,
    /// account }]`. The account's claims under challenge, and the
    /// challenges it started, whose turn is the account's; `deadline` is
    /// until when the move can be made without forfeiting (the
    /// attestation's clock, ms; null for a claim on the other party's
    /// missed deadline), `timeLeft` ms from `now`, `account` the one that
    /// would sign. Empty with `autoDefend` on: the module answers them.
    fn awaiting(&self) -> String;
    /// Make the next move in the dispute on `claim` (hex) on the configured
    /// attestation `program` (hex, or empty), as the configured account:
    /// one transaction, `{ move, dispute }` (`dispute`: its status). The
    /// call of a person who answers disputes themselves; with `autoDefend`
    /// off nothing else sends a move. `challenger` (hex) names the dispute
    /// if the claim has several, else empty. Refused if no move is due.
    /// Answers `busy: ...` while the duties' pass runs: try again.
    fn respond(&self, program: String, claim: String, challenger: String) -> String;
    /// Run the duties once now (the worker runs them every 20 s): `{ events,
    /// errors }`.
    fn tick(&self) -> String;

    fn on_context_ready(&self, _ctx: &RustModuleContext) {}
}

pub trait MoneroAttestationModuleEvents {
    /// A pending claim the module finds wrong, once per claim: one entry of
    /// `suspicious_headers`, as JSON.
    fn fraud_detected(&self, payload: String);
    /// A dispute the configured account is party to moved: its
    /// `dispute_status`, as JSON.
    fn dispute_changed(&self, payload: String);
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated/provider_gen.rs"));

/// How long the SDK's call to the node waits (the guard's, [`Policy::read`],
/// is a little longer).
const NODE_TIMEOUT: Duration = Duration::from_secs(25);

/// How long the SDK's call to `lez_core` waits for a read.
const LEZ_READ_TIMEOUT: Duration = Duration::from_secs(25);

/// The calls out to `monero_node_module` and to `lez_core`: their limits,
/// the calls outstanding on each, and `lez_core`'s transaction lane.
static NODE: LazyLock<Arc<Remote>> = LazyLock::new(|| Arc::new(Remote::new("monero_node_module", Policy::default())));
static LEZ: LazyLock<Arc<Remote>> = LazyLock::new(|| Arc::new(Remote::new("lez_core", Policy::default())));

type NodeG = Guarded<NodeClient>;
type LezG = Guarded<LezClient>;

fn node_client(network: &str) -> NodeG {
    Guarded::new(NodeClient { network: network.to_owned() }, Arc::clone(&NODE))
}

fn lez_client(refuse: Option<String>, payer: String, yields: bool) -> LezG {
    Guarded::new(LezClient { refuse, payer, yields }, Arc::clone(&LEZ))
}

/// `monero_node_module`, for the configured network.
struct NodeClient {
    network: String,
}

impl Node for NodeClient {
    fn json_rpc(&self, method: &str, params: Value) -> Result<Value> {
        let r = modules()
            .monero_node_module
            .raw_json_rpc_with_timeout(&self.network, method, &params.to_string(), NODE_TIMEOUT)
            .map_err(|e| format!("monero_node_module: {e}"))?;
        unwrap_ok(&r)
    }

    fn endpoint(&self, path: &str, body: Value) -> Result<Value> {
        let r = modules()
            .monero_node_module
            .raw_endpoint_with_timeout(&self.network, path.trim_start_matches('/'), &body.to_string(), NODE_TIMEOUT)
            .map_err(|e| format!("monero_node_module: {e}"))?;
        unwrap_ok(&r)
    }
}

/// How long `lez_core` may take to simulate and send a transaction, or to
/// see it in a block.
const LEZ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// `lez_core`. `refuse`: why nothing may be sent (the attestation failed
/// its program check), if so. `payer`: the configured account (hex), which
/// pays every transaction's fees, also of the messages no account signs
/// (`FinalizeAll`, `Timeout`, `Withdraw`, `CloseDispute`, `DropClaim`):
/// `lez_core` adds it as a co-signing fee payer, outside the account list.
struct LezClient {
    refuse: Option<String>,
    payer: String,
    /// A background sender (a push job, the duties): it lets the reads that
    /// wait go first ([`READS`]).
    yields: bool,
}

/// The reads in flight. `lez_core` answers one call at a time, and a send
/// holds its wallet while it simulates and sends (not while the transaction
/// waits for its block: [`inclusion`]), so a read waits for the send in
/// flight; a background sender waits for the reads that are waiting before it
/// sends the next, so they wait for one send and not for a queue of them.
static READS: ReadGate = ReadGate::new();

/// The longest a background send waits for reads to end.
const READ_PRIORITY: Duration = Duration::from_secs(3);

impl Lez for LezClient {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        if let Some(why) = &self.refuse {
            return Err(format!("refused: {why}"));
        }
        if self.yields {
            READS.wait_idle(READ_PRIORITY);
        }
        // The lane (one transaction at a time: [`Guarded`]) is held by the
        // caller, for this send only, and for no longer than its timeout.
        // The configured account pays, with the wallet's default fees. The
        // wallet simulates the transaction first and refuses one that would
        // revert; it answers `{ success, tx_hash, error, … }` once the
        // sequencer took it.
        //
        // The nonces of the accounts that sign it (the payer's too) before the
        // send: a higher one says the transaction is in a block (`inclusion`).
        let watch = Watch::before(signing(&accounts, &signers, &self.payer), |id| self.account(id))?;
        let modules = modules();
        let lez = &modules.lez_core;
        let r = lez
            .send_generic_public_transaction_with_timeout(
                &accounts,
                root,
                &signers,
                &message,
                &self.payer,
                &actor_programs,
                "",
                false,
                LEZ_TIMEOUT,
            )
            .map_err(|e| format!("lez_core: {e}"))?;
        let sent: Value = serde_json::from_str(&r).map_err(|e| format!("lez_core: bad reply {r:?}: {e}"))?;
        let hash = match (sent["success"].as_bool(), sent["tx_hash"].as_str()) {
            (Some(true), Some(hash)) if !hash.is_empty() => hash.to_owned(),
            _ => return Err(format!("lez_core: not sent: {}", sent["error"].as_str().unwrap_or(&r))),
        };
        // Wait for its block: the next header's dry run must see what this
        // one wrote, and its nonce. The wait is short reads from this thread
        // every [`inclusion::PACE`]: `lez_core`'s `poll_transaction_status`
        // holds `lez_core`, and every read of LEZ, for the whole wait.
        let in_block = inclusion::included(
            &watch,
            &hash,
            |id| self.account(id),
            |hash| lez.poll_transaction_status_with_timeout(hash, LEZ_TIMEOUT).map_err(|e| format!("lez_core: {e}")),
            &Wall::start(),
            LEZ_TIMEOUT,
        )?;
        if !in_block {
            return Err(format!("lez_core: transaction {hash} not included"));
        }
        let tx = lez.get_transaction_with_timeout(&hash, LEZ_READ_TIMEOUT).map_err(|e| format!("lez_core: {e}"))?;
        let tx: Value = serde_json::from_str(&tx).unwrap_or(Value::Null);
        if tx["receipt"]["success"].as_bool() == Some(false) {
            return Err(format!("lez_core: transaction {hash} reverted: {}", tx["receipt"]));
        }
        Ok(sent)
    }

    fn account(&self, id: &str) -> Result<Value> {
        let r = modules()
            .lez_core
            .get_account_public_with_timeout(id, LEZ_READ_TIMEOUT)
            .map_err(|e| format!("lez_core: {e}"))?;
        // Empty for a missing account and for any wallet error alike (FFI
        // error 1 while no wallet is open, 10 for an account the sequencer
        // does not have): `Lez::account`'s Null.
        if r.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&r).map_err(|e| e.to_string())
    }

    fn wallet_open(&self) -> Result<Option<bool>> {
        // `get_account_public` answers nothing for a closed wallet and for a
        // missing account alike; a closed wallet lists no account (and `lez_core`
        // logs "wallet FFI error 1"). An open wallet that signs holds one.
        let accounts =
            modules().lez_core.list_accounts_with_timeout(LEZ_READ_TIMEOUT).map_err(|e| format!("lez_core: {e}"))?;
        Ok(Some(!accounts.is_empty()))
    }
}

/// A module's answer: `{ ok, result }` or `{ ok: false, error }` (the Rust
/// modules' JSON strings), `{ success, value, error }` (a C++ module's
/// `LogosResult`, as the SDK hands it over), or anything else as it is.
fn unwrap_ok(s: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(s).map_err(|e| format!("bad reply: {e}"))?;
    let error = |v: &Value| v["error"].as_str().map(str::to_owned).unwrap_or_else(|| v["error"].to_string());
    match (v["ok"].as_bool(), v["success"].as_bool()) {
        (Some(true), _) => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
        (None, Some(true)) => Ok(v.get("value").cloned().unwrap_or(Value::Null)),
        (Some(false), _) | (None, Some(false)) => Err(error(&v)),
        (None, None) => Ok(v),
    }
}

fn ok(result: Value) -> String {
    json!({ "ok": true, "result": result }).to_string()
}

fn err(msg: impl std::fmt::Display) -> String {
    json!({ "ok": false, "error": msg.to_string() }).to_string()
}

fn reply(r: Result<Value>) -> String {
    match r {
        Ok(v) => ok(v),
        Err(e) => err(e),
    }
}

/// `value` as the module's JSON ([`view`]).
fn json_of<T: serde::Serialize + ?Sized>(value: &T) -> Result<Value> {
    view::to_json(value, None)
}

#[derive(Default)]
struct MoneroAttestationModuleImpl {
    /// The stored config, as the calls and the worker read it: held to copy
    /// it or to replace it, never across a call to the node or to LEZ.
    config: Arc<Mutex<Config>>,
    path: Mutex<Option<PathBuf>>,
    /// The duties' memory, saved under the persistence path.
    duties: Arc<Mutex<Duties>>,
    /// The duties' state as last left, for reads while `duties` is held.
    seen: Arc<Mutex<DutyState>>,
    /// The configured attestation's program check, shared with the worker.
    check: Arc<Mutex<Option<ProgramCheck>>>,
    /// The push job: one at a time.
    push: Arc<PushJobs>,
    /// What `autoRelay` found and says (`push_status`'s `autoRelay`).
    auto: Arc<AutoRelay>,
    /// The duties' worker is in a pass.
    in_pass: Arc<AtomicBool>,
    /// When the worker's last pass ended (wall clock, ms; 0: none yet).
    last_pass: Arc<AtomicU64>,
    worker: AtomicBool,
}

/// The program check of `config`'s attestation: the one in `slot` if it is
/// for the same attestation and settings and settled, else a new one, kept.
/// None if no attestation is configured.
fn ensure_check(config: &Config, slot: &Mutex<Option<ProgramCheck>>) -> Option<ProgramCheck> {
    if config.attestation.is_empty() {
        return None;
    }
    // Not held while lez_core answers: its answers come through the main
    // thread, which may be waiting for this lock (see `with_duties`).
    let kept = slot.lock().ok()?.clone();
    let program = config.attestation().ok()?;
    let c = match program_check::kept_or_new(kept.as_ref(), &lez_client(None, String::new(), false), &program, config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("monero_attestation_module: program check: {e}");
            return None;
        }
    };
    if kept.as_ref() != Some(&c) {
        if !c.settled() {
            eprintln!("monero_attestation_module: attestation not checked yet: {}", c.reason);
        } else if c.ok {
            eprintln!(
                "monero_attestation_module: attestation {} verified: image id {} ({}), immutable {}{}",
                c.program,
                c.expected,
                c.expected_from,
                c.immutable.unwrap_or(false),
                if c.allow_mutable { " (allowMutable: a devnet)" } else { "" }
            );
        } else {
            eprintln!("monero_attestation_module: attestation refused: {}", c.reason);
        }
    }
    if let Ok(mut slot) = slot.lock() {
        *slot = Some(c.clone());
    }
    Some(c)
}

/// What sends must say: why they are refused, if they are.
fn refusal(check: &Option<ProgramCheck>, config: &Config) -> Option<String> {
    if config.attestation.is_empty() {
        return None;
    }
    match check {
        Some(c) if c.ok => None,
        Some(c) => Some(c.reason.clone()),
        None => Some("the attestation program is not checked yet".into()),
    }
}

fn chain_of(config: &Config, check: &Option<ProgramCheck>) -> MoneroAttestation<NodeG, LezG> {
    chain_with(config, check, false)
}

/// [`chain_of`], for a background sender (`yields`: it steps aside for reads).
fn chain_with(config: &Config, check: &Option<ProgramCheck>, yields: bool) -> MoneroAttestation<NodeG, LezG> {
    MoneroAttestation {
        node: node_client(&config.network),
        lez: lez_client(refusal(check, config), config.account.clone(), yields),
        config: config.clone(),
    }
}

/// Announce what the duties did.
fn emit(events: &[DutyEvent]) {
    for e in events {
        match e {
            DutyEvent::FraudDetected(v) => emit_fraud_detected(&v.to_string()),
            DutyEvent::DisputeChanged(v) => emit_dispute_changed(&v.to_string()),
        }
    }
}

/// The duties' flag, set while a pass runs (also if it panics).
struct InPass<'a>(&'a AtomicBool);

impl<'a> InPass<'a> {
    fn enter(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::SeqCst);
        InPass(flag)
    }
}

impl Drop for InPass<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// What the worker and the calls share: each is an `Arc`, and none is held
/// across a call to the node or to LEZ.
#[derive(Clone)]
struct Shared {
    config: Arc<Mutex<Config>>,
    duties: Arc<Mutex<Duties>>,
    seen: Arc<Mutex<DutyState>>,
    check: Arc<Mutex<Option<ProgramCheck>>>,
    push: Arc<PushJobs>,
    auto: Arc<AutoRelay>,
    in_pass: Arc<AtomicBool>,
}

/// Why the program check refuses the attestation, if it does, for
/// `autoRelay`'s state.
fn refused(check: &Option<ProgramCheck>, config: &Config) -> Option<Refusal> {
    refusal(check, config)
        .map(|reason| Refusal { code: check.as_ref().map_or("unchecked", |c| c.code.as_str()).to_owned(), reason })
}

/// Run push job `job` as `autoRelay`'s catch-up, up to `to_height`, on a
/// thread of its own: the same job as `push_headers`' ([`jobs::run_push_as`]),
/// which stops when `autoRelay` is off and finalizes between its transactions.
fn spawn_catch_up(sh: &Shared, config: &Config, job: u64, to_height: u64) {
    let (push, duties, seen, check, auto, shared_config) = (
        Arc::clone(&sh.push),
        Arc::clone(&sh.duties),
        Arc::clone(&sh.seen),
        Arc::clone(&sh.check),
        Arc::clone(&sh.auto),
        Arc::clone(&sh.config),
    );
    let config = config.clone();
    let started = std::thread::Builder::new().name("catch_up".into()).spawn(move || {
        let chain = chain_with(&config, &ensure_check(&config, &check), true);
        let wanted = || shared_config.lock().unwrap_or_else(|e| e.into_inner()).auto_relay;
        relaying::run_catch_up(&push, job, &chain, &duties, &seen, to_height, &auto, &wanted, &PushPolicy::default());
    });
    if let Err(e) = started {
        let error = format!("cannot start the catch-up: {e}");
        sh.push.finish(job, Err(error.clone()));
        sh.auto.job_ended(JobEnd::Failed { error, progressed: false });
    }
}

/// One pass of the duties, if there is anything to do: relaying or
/// watching on, or a dispute open ([`relaying::run_pass`]).
fn tick_once(sh: &Shared, config: &Config) -> Result<TickOut> {
    let nothing = || TickOut { events: Vec::new(), errors: Vec::new(), relayed: crate::duties::Relayed::Idle };
    if config.attestation.is_empty() {
        if config.auto_relay {
            sh.auto.note_wait(Wait::new(WaitWhy::NoAttestation, "no attestation program is configured"));
        }
        return Ok(nothing());
    }
    // Held for the whole pass (a dispute's moves must not be made twice), but
    // every call in it is bounded, and no one waits for it for good.
    let mut d = jobs::lock_for(&sh.duties, DUTIES_WAIT)?;
    let open = d.state.disputes.iter().any(|e| e.outcome == crate::duties::Outcome::Open);
    let owns = !d.state.own.is_empty();
    if !(config.auto_relay || config.auto_watch || open || owns) {
        return Ok(nothing());
    }
    let _pass = InPass::enter(&sh.in_pass);
    let check = ensure_check(config, &sh.check);
    // While a push job sends, the pass does not relay or finalize and reads
    // little ([`MoneroAttestation::tick_as`]): `autoRelay` takes over once the
    // job has ended (done, failed or cancelled), from the attestation's tip.
    // When it is more than a batch behind, the pass starts such a job itself.
    let chain = chain_with(config, &check, true);
    let out =
        relaying::run_pass(&chain, &mut d, &sh.auto, &sh.push, refused(&check, config).as_ref(), &mut |job, to| {
            spawn_catch_up(sh, config, job, to);
        });
    if let Ok(mut seen) = sh.seen.lock() {
        *seen = d.state.clone();
    }
    Ok(out)
}

/// How long the worker waits for the duties (a `respond` or `challenge` holds
/// them for one transaction at most).
const DUTIES_WAIT: Duration = Duration::from_secs(60);

/// What a call that needs the duties says while the worker holds them.
const BUSY: &str =
    "busy: the module's duties are running (a transaction waits for its block); try again in a few seconds";

/// How long `push_headers` waits for the job to read what is missing before
/// it answers (the plan is then in the status, whenever it is read).
const PLAN_WAIT: Duration = Duration::from_secs(3);

impl MoneroAttestationModuleImpl {
    /// What the worker and the calls share.
    fn shared(&self) -> Shared {
        Shared {
            config: Arc::clone(&self.config),
            duties: Arc::clone(&self.duties),
            seen: Arc::clone(&self.seen),
            check: Arc::clone(&self.check),
            push: Arc::clone(&self.push),
            auto: Arc::clone(&self.auto),
            in_pass: Arc::clone(&self.in_pass),
        }
    }

    /// The stored config, copied: nothing is held while it is used.
    fn cfg(&self) -> Config {
        self.config.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn chain(&self) -> MoneroAttestation<NodeG, LezG> {
        let config = self.cfg();
        chain_of(&config, &ensure_check(&config, &self.check))
    }

    /// `f` on the duties, if no one else holds them; else refused, [`BUSY`].
    ///
    /// The worker holds them for a whole pass of its duties, which waits
    /// for each transaction's block; a call that waited for them would hold
    /// its own thread for the pass (and, were the module single-threaded,
    /// every call after it).
    fn with_duties<T>(&self, f: impl FnOnce(&mut Duties) -> Result<T>) -> Result<T> {
        let mut d = match self.duties.try_lock() {
            Ok(d) => d,
            Err(std::sync::TryLockError::WouldBlock) => return Err(BUSY.into()),
            Err(std::sync::TryLockError::Poisoned(e)) => return Err(e.to_string()),
        };
        let r = f(&mut d);
        if let Ok(mut seen) = self.seen.lock() {
            *seen = d.state.clone();
        }
        r
    }

    /// `f` on the duties to read them: while someone else holds them, on
    /// the state they were last left in.
    fn read_duties<T>(&self, f: impl FnOnce(&mut Duties) -> Result<T>) -> Result<T> {
        match self.duties.try_lock() {
            Ok(mut d) => f(&mut d),
            Err(std::sync::TryLockError::WouldBlock) => {
                let state = self.seen.lock().map_err(|e| e.to_string())?.clone();
                f(&mut Duties::view(state))
            }
            Err(std::sync::TryLockError::Poisoned(e)) => Err(e.to_string()),
        }
    }

    /// Refuse to send while a push runs (`what` says what was asked): its
    /// transactions and this one's would build on the same state.
    fn not_while_pushing(&self, what: &str) -> Result<()> {
        if self.push.running() {
            return Err(format!("a push is running: {what} waits for it (push_status, push_cancel)"));
        }
        Ok(())
    }

    /// Check, save and use `config`.
    fn store_config(&self, config: Config) -> Result<()> {
        config.check()?;
        // `autoRelay` may be switched at any time, a push running or not: the
        // push is the one sender while it runs ([`tick_once`]), and the duties
        // go on from the tip when it ends. Switching it off does not stop it.
        let mut stored = self.config.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(path) = &*self.path.lock().unwrap_or_else(|e| e.into_inner()) {
            std::fs::write(path, serde_json::to_string_pretty(&config).expect("serializable"))
                .map_err(|e| format!("cannot save the config: {e}"))?;
        }
        // What `autoRelay` found, and its hold-off, are for the settings it
        // found them under: switching it off or on, or pointing it elsewhere,
        // starts afresh. (A catch-up running when it is switched off stops by
        // itself: it asks the config before each transaction.)
        let afresh = !config.auto_relay
            || !stored.auto_relay
            || (&config.account, &config.attestation, &config.network)
                != (&stored.account, &stored.attestation, &stored.network);
        *stored = config;
        drop(stored);
        if afresh {
            self.auto.reset();
        }
        Ok(())
    }

    /// The claim `claim` (hex) on `program` (hex, or the configured).
    fn claim_of(&self, program: &str, claim: &str) -> Result<(crate::AccountId, crate::AccountId)> {
        Ok((self.program(program)?, crate::hash(claim).map_err(|e| format!("claim: {e}"))?))
    }

    /// `program` in hex, or the configured attestation if empty.
    fn program(&self, program: &str) -> Result<crate::AccountId> {
        if program.is_empty() {
            self.cfg().attestation()
        } else {
            crate::hash(program).map_err(|e| format!("program: {e}"))
        }
    }

    fn evidence_json(&self, e: &Evidence) -> Result<Value> {
        let mut v = json_of(e)?;
        v["borsh"] = Value::String(hex::encode(borsh::to_vec(e).map_err(|e| e.to_string())?));
        let config = self.cfg();
        if !config.attestation.is_empty() {
            let tx_hash = e.tx.parse().map_err(|e| format!("{e:?}"))?.hash;
            match config.attestation().and_then(|a| self.chain().place(&a, &tx_hash, &e.inclusion)) {
                Ok(placed) => v["attested"] = inclusion_json(&placed),
                Err(error) => {
                    v["attested"] = Value::Null;
                    v["attestedError"] = Value::String(error);
                }
            }
        }
        Ok(v)
    }

    /// The push job's status, with whether the duties are in a pass.
    fn push_status_json(&self) -> Value {
        let mut v = self.push.status();
        let auto_relay = self.cfg().auto_relay;
        v["autoRelay"] = self.auto.status(auto_relay, &self.push);
        // Whether the claims whose windows ran are finalized: only `autoRelay`
        // finalizes on its own, and says so when it cannot.
        v["autoRelay"]["finalize"] = match self.seen.lock() {
            Ok(seen) if auto_relay => seen.finalize.json(),
            _ => Value::Null,
        };
        v["dutiesRunning"] = Value::Bool(self.in_pass.load(Ordering::SeqCst));
        v["dutiesLastPassAt"] = match self.last_pass.load(Ordering::SeqCst) {
            0 => Value::Null,
            at => Value::from(at),
        };
        v
    }
}

fn inclusion_json(i: &crate::Inclusion) -> Value {
    json!({
        "blockHash": hex::encode(i.block_hash),
        "height": i.height,
        "timestamp": i.timestamp,
        "confirmations": i.confirmations,
    })
}

/// Who is calling this dispatch. Read at the top of each method, on the dispatching thread (the SDK
/// answers `Unknown` anywhere else).
fn caller() -> crate::gate::Caller {
    use crate::gate::Caller;
    match logos_rust_sdk::current_caller() {
        logos_rust_sdk::LogosCaller::Unknown => Caller::Unknown,
        logos_rust_sdk::LogosCaller::HostAnchor => Caller::Host,
        logos_rust_sdk::LogosCaller::Module { name, .. } => Caller::Module(name),
        logos_rust_sdk::LogosCaller::Derived { parent, leaf } => Caller::Derived { parent, leaf },
        logos_rust_sdk::LogosCaller::Operator { name } => Caller::Operator(name),
    }
}

/// The first line of every method: it asks `gate::METHODS` whether its caller may call it
/// (module/README.md, "Who may call"), and answers the refusal (and says it in the log) when not.
macro_rules! gate {
    ($method:literal) => {
        if let Err(refused) = crate::gate::admit($method, &caller(), crate::gate::host_allowed()) {
            eprintln!("monero_attestation_module: {refused}");
            return err(refused);
        }
    };
}

impl MoneroAttestationModule for MoneroAttestationModuleImpl {
    fn on_context_ready(&self, ctx: &RustModuleContext) {
        let base = PathBuf::from(&ctx.instance_persistence_path);
        let path = base.join("monero_attestation.json");
        let config = {
            let mut stored = self.config.lock().expect("not poisoned");
            if let Some(c) = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str(&s).ok()) {
                *stored = c;
            }
            stored.clone()
        };
        *self.path.lock().expect("not poisoned") = Some(path);
        // Disputes survive a restart: the duties are saved on every move.
        let loaded = Duties::load(Some(base.join("duties.json")));
        *self.seen.lock().expect("not poisoned") = loaded.state.clone();
        *self.duties.lock().expect("not poisoned") = loaded;
        // The attestation's program check, once LEZ answers (again on each
        // call until it does).
        ensure_check(&config, &self.check);
        if config.auto_relay || config.auto_watch || config.auto_defend {
            eprintln!(
                "monero_attestation_module: account {} signs on its own (autoRelay {}, autoDefend {}, autoWatch {}): a hot wallet",
                config.account, config.auto_relay, config.auto_defend, config.auto_watch
            );
        }
        if !self.worker.swap(true, Ordering::SeqCst) {
            let (sh, last_pass) = (self.shared(), Arc::clone(&self.last_pass));
            let started = std::thread::Builder::new().name("duties".into()).spawn(move || {
                // What the last pass said: a pass that finds the same thing
                // again (not staked, the wallet closed) says it once.
                let mut said: Vec<String> = Vec::new();
                // Never stops, and never dies of a pass: a panic is logged
                // and the next pass runs ([`jobs::run_worker`]).
                jobs::run_worker(TICK, &AtomicBool::new(false), || {
                    let config = sh.config.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let errors = match tick_once(&sh, &config) {
                        Ok(out) => {
                            emit(&out.events);
                            out.errors
                        }
                        Err(e) => vec![e],
                    };
                    for e in errors.iter().filter(|e| !said.contains(e)) {
                        eprintln!("monero_attestation_module: duties: {e}");
                    }
                    said = errors;
                    last_pass.store(jobs::wall_ms(), Ordering::SeqCst);
                });
            });
            if let Err(e) = started {
                eprintln!("monero_attestation_module: duties: cannot start the worker: {e}");
                self.worker.store(false, Ordering::SeqCst);
            }
        }
    }

    fn configure(&self, config_json: String) -> String {
        gate!("configure");
        let config: Config = match serde_json::from_str(&config_json) {
            Ok(c) => c,
            Err(e) => return err(format!("bad config: {e}")),
        };
        if let Err(e) = self.store_config(config) {
            return err(e);
        }
        let config = self.cfg();
        reply(json_of(&ensure_check(&config, &self.check)))
    }

    fn set_auto_defend(&self, enabled: bool) -> String {
        gate!("set_auto_defend");
        let config = Config { auto_defend: enabled, ..self.cfg() };
        reply(self.store_config(config).map(|()| json!({ "autoDefend": enabled })))
    }

    fn set_auto_relay(&self, enabled: bool) -> String {
        gate!("set_auto_relay");
        let config = Config { auto_relay: enabled, ..self.cfg() };
        reply(self.store_config(config).map(|()| json!({ "autoRelay": enabled })))
    }

    fn get_config(&self) -> String {
        gate!("get_config");
        reply(serde_json::to_value(self.cfg()).map_err(|e| e.to_string()))
    }

    fn program_check(&self) -> String {
        gate!("program_check");
        let _read = READS.enter();
        let config = self.cfg();
        reply(json_of(&ensure_check(&config, &self.check)))
    }

    fn height(&self) -> String {
        gate!("height");
        reply(self.chain().height().map(Value::from))
    }

    fn block(&self, height: u64) -> String {
        gate!("block");
        let run = || {
            let b = self.chain().block(height)?;
            Ok(json!({
                "height": b.height,
                "hash": hex::encode(b.hash),
                "header": hex::encode(&b.header),
                "txRoot": hex::encode(b.tx_root()?),
                "txHashes": b.tx_hashes.iter().map(hex::encode).collect::<Vec<_>>(),
            }))
        };
        reply(run())
    }

    fn evidence(&self, txid: String) -> String {
        gate!("evidence");
        let _read = READS.enter();
        reply(self.chain().evidence(&txid).and_then(|e| self.evidence_json(&e)))
    }

    fn checkpoint(&self, top: u64, max_fork_depth: u64) -> String {
        gate!("checkpoint");
        let run = || -> Result<Value> {
            let cp = self.chain().checkpoint(top, max_fork_depth)?;
            let tip = cp.entries.last().ok_or("an empty checkpoint")?;
            Ok(json!({
                "height": tip.height,
                "hash": hex::encode(tip.hash),
                "network": format!("{:?}", cp.network),
                "maxForkDepth": cp.max_fork_depth,
                "borsh": hex::encode(borsh::to_vec(&cp).map_err(|e| e.to_string())?),
            }))
        };
        reply(run())
    }

    fn initialize(&self, checkpoint: String, pow: String) -> String {
        gate!("initialize");
        let run = || -> Result<Value> {
            let pow: PowMode = if pow.trim().eq_ignore_ascii_case("unchecked") {
                PowMode::Unchecked
            } else {
                serde_json::from_str(&pow).map_err(|e| format!("pow: {e} (unchecked, or a PowMode as JSON)"))?
            };
            let chain = self.chain();
            let cp = match Some(checkpoint.trim()).filter(|c| !c.is_empty()) {
                Some(hex_cp) => hex::decode(hex_cp.trim()).map_err(|e| format!("checkpoint: {e}"))?,
                // The node's last block: its height counts the blocks.
                None => {
                    let top = chain.height()?.checked_sub(1).ok_or("the node has no blocks")?;
                    borsh::to_vec(&chain.checkpoint(top, 100)?).map_err(|e| e.to_string())?
                }
            };
            let tip: Checkpoint = borsh::from_slice(&cp).map_err(|e| format!("checkpoint: {e}"))?;
            let tip = tip.entries.last().ok_or("an empty checkpoint")?;
            chain.initialize(&cp, pow)?;
            Ok(json!({ "height": tip.height, "hash": hex::encode(tip.hash) }))
        };
        reply(run())
    }

    fn attestation(&self, program: String) -> String {
        gate!("attestation");
        let _read = READS.enter();
        let run = || {
            let configured = program.is_empty();
            let program = self.program(&program)?;
            let head = self.chain().head(&program)?;
            let mut v = json_of(&head)?;
            v["program"] = Value::String(hex::encode(program));
            v["configHash"] = Value::String(hex::encode(head.config.hash()));
            if configured {
                let config = self.cfg();
                v["programCheck"] = json_of(&ensure_check(&config, &self.check))?;
            }
            Ok(v)
        };
        reply(run())
    }

    fn place(&self, program: String, txid: String) -> String {
        gate!("place");
        let _read = READS.enter();
        let run = || {
            let program = self.program(&program)?;
            let chain = self.chain();
            let e = chain.evidence(&txid)?;
            let tx_hash = crate::hash(&txid)?;
            Ok(inclusion_json(&chain.place(&program, &tx_hash, &e.inclusion)?))
        };
        reply(run())
    }

    fn submit_header(&self, height: u64) -> String {
        gate!("submit_header");
        let run = || {
            self.not_while_pushing("submit_header")?;
            self.chain().submit_header(height).map(|h| json!({ "hash": hex::encode(h) }))
        };
        reply(run())
    }

    fn relay(&self, max_blocks: u64) -> String {
        gate!("relay");
        let run = || {
            self.not_while_pushing("relay")?;
            self.chain().relay(max_blocks).map(|(from, to)| json!({ "from": from, "to": to }))
        };
        reply(run())
    }

    fn relayer(&self, program: String, relayer: String) -> String {
        gate!("relayer");
        let _read = READS.enter();
        let run = || {
            let program = self.program(&program)?;
            let relayer = if relayer.is_empty() {
                self.cfg().account_id()?
            } else {
                crate::hash(&relayer).map_err(|e| format!("relayer: {e}"))?
            };
            Ok(crate::relayer_json(&relayer, self.chain().relayer(&program, &relayer)?.as_ref()))
        };
        reply(run())
    }

    fn set_acts_for(&self, acts_for: String) -> String {
        gate!("set_acts_for");
        let run = || {
            let acts_for = if acts_for.is_empty() {
                None
            } else {
                Some(crate::hash(&acts_for).map_err(|e| format!("actsFor: {e}"))?)
            };
            self.chain().set_acts_for(acts_for)?;
            Ok(json!({ "actsFor": acts_for.map(hex::encode) }))
        };
        reply(run())
    }

    fn push_headers(&self, to_height: u64) -> String {
        gate!("push_headers");
        let config = self.cfg();
        if config.auto_relay {
            if self.push.kind() == PushKind::Auto {
                // Not a second push: the automatic one is already catching up.
                return json!({
                    "ok": false,
                    "error": "autoRelay is catching up on its own: its push is running (push_status); switch autoRelay off to stop it",
                    "status": self.push_status_json(),
                })
                .to_string();
            }
            return err("autoRelay is on: the module pushes headers on its own");
        }
        let job = match self.push.start() {
            Ok(job) => job,
            Err(status) => {
                return json!({ "ok": false, "error": "a push is running", "status": status }).to_string();
            }
        };
        // The job's thread reads what is missing and sends; this call waits
        // only for the plan, so that a push that cannot start says why.
        let (push, duties, seen, check) =
            (Arc::clone(&self.push), Arc::clone(&self.duties), Arc::clone(&self.seen), Arc::clone(&self.check));
        let started = std::thread::Builder::new().name("push_headers".into()).spawn(move || {
            let chain = chain_with(&config, &ensure_check(&config, &check), true);
            jobs::run_push(&push, job, &chain, &duties, &seen, to_height);
        });
        if let Err(e) = started {
            self.push.finish(job, Err(format!("cannot start the push: {e}")));
            return err(format!("cannot start the push: {e}"));
        }
        match self.push.wait_planned(job, PLAN_WAIT) {
            Planned::Failed(e) => err(e),
            Planned::Total(total) => ok(json!({ "job": job, "total": total, "status": self.push_status_json() })),
            Planned::Pending => ok(json!({ "job": job, "total": null, "status": self.push_status_json() })),
        }
    }

    fn push_status(&self) -> String {
        gate!("push_status");
        ok(self.push_status_json())
    }

    fn push_cancel(&self) -> String {
        gate!("push_cancel");
        let cancelled = self.push.cancel();
        ok(json!({ "cancelled": cancelled, "status": self.push_status_json() }))
    }

    fn step_aside(&self, ms: u64) -> String {
        gate!("step_aside");
        self.push.step_aside(Duration::from_millis(ms));
        ok(json!({ "asideMs": self.push.aside().map_or(0, |d| d.as_millis() as u64) }))
    }

    fn stake(&self) -> String {
        gate!("stake");
        reply(self.chain().stake().map(|a| json!({ "amount": a.to_string() })))
    }

    fn unstake(&self) -> String {
        gate!("unstake");
        reply(self.chain().unstake().map(|()| Value::Null))
    }

    fn withdraw(&self) -> String {
        gate!("withdraw");
        reply(self.chain().withdraw().map(|a| json!({ "amount": a.to_string() })))
    }

    fn headers(&self, program: String, from: u64, to: u64) -> String {
        gate!("headers");
        let _read = READS.enter();
        let run = || {
            let program = self.program(&program)?;
            let me = self.cfg().account_id().ok();
            let found = self.chain().headers(&program, from, to)?;
            Ok(Value::Array(found.iter().map(|h| h.to_json(me.as_ref())).collect()))
        };
        reply(run())
    }

    fn suspicious_headers(&self, program: String) -> String {
        gate!("suspicious_headers");
        let _read = READS.enter();
        let run = || {
            let program = self.program(&program)?;
            let found = self.chain().suspicious(&program)?;
            Ok(Value::Array(found.iter().map(|s| s.to_json()).collect()))
        };
        reply(run())
    }

    fn challenge(&self, program: String, claim: String) -> String {
        gate!("challenge");
        let run = || {
            let (program, claim) = self.claim_of(&program, &claim)?;
            let chain = self.chain();
            let event = self.with_duties(|d| chain.challenge(d, &program, &claim))?;
            emit(std::slice::from_ref(&event));
            let DutyEvent::DisputeChanged(status) = event else { return Err("unexpected event".into()) };
            Ok(status)
        };
        reply(run())
    }

    fn dispute_status(&self, program: String, claim: String) -> String {
        gate!("dispute_status");
        let _read = READS.enter();
        let run = || {
            let (program, claim) = self.claim_of(&program, &claim)?;
            let chain = self.chain();
            self.read_duties(|d| chain.dispute_status(d, &program, &claim))
        };
        reply(run())
    }

    fn disputes(&self) -> String {
        gate!("disputes");
        let _read = READS.enter();
        let run = || {
            let chain = self.chain();
            self.read_duties(|d| {
                let ids: Vec<_> = d.state.disputes.iter().map(|e| (e.claim, e.challenger)).collect();
                ids.iter().map(|id| chain.dispute_json(d, id)).collect::<Result<Vec<_>>>().map(Value::Array)
            })
        };
        reply(run())
    }

    fn awaiting(&self) -> String {
        gate!("awaiting");
        let _read = READS.enter();
        let chain = self.chain();
        reply(self.read_duties(|d| chain.awaiting(d)))
    }

    fn respond(&self, program: String, claim: String, challenger: String) -> String {
        gate!("respond");
        let run = || {
            let (program, claim) = self.claim_of(&program, &claim)?;
            let challenger = Some(challenger.trim())
                .filter(|c| !c.is_empty())
                .map(|c| crate::hash(c).map_err(|e| format!("challenger: {e}")))
                .transpose()?;
            let chain = self.chain();
            let (kind, event) = self.with_duties(|d| chain.respond(d, &program, &claim, challenger.as_ref()))?;
            emit(std::slice::from_ref(&event));
            let DutyEvent::DisputeChanged(status) = event else { return Err("unexpected event".into()) };
            Ok(json!({ "move": kind, "dispute": status }))
        };
        reply(run())
    }

    fn tick(&self) -> String {
        gate!("tick");
        let run = || {
            let TickOut { events, errors, .. } = {
                let (sh, config) = (self.shared(), self.cfg());
                let check = ensure_check(&config, &self.check);
                let chain = chain_of(&config, &check);
                let refused = refused(&check, &config);
                self.with_duties(|d| {
                    Ok(relaying::run_pass(&chain, d, &self.auto, &self.push, refused.as_ref(), &mut |job, to| {
                        spawn_catch_up(&sh, &config, job, to);
                    }))
                })?
            };
            emit(&events);
            let events: Vec<Value> = events
                .iter()
                .map(|e| match e {
                    DutyEvent::FraudDetected(v) => json!({ "fraudDetected": v }),
                    DutyEvent::DisputeChanged(v) => json!({ "disputeChanged": v }),
                })
                .collect();
            Ok(json!({ "events": events, "errors": errors }))
        };
        reply(run())
    }
}

#[no_mangle]
pub extern "Rust" fn logos_module_install() {
    install::<MoneroAttestationModuleImpl>();
}
