//! Logos module glue for `monero_attestation_module` (Rust-first authoring).
//!
//! The builder derives the `.lidl` contract from the
//! [`MoneroAttestationModule`] trait. Every method returns a JSON string,
//! `{ "ok": true, "result": … }` or `{ "ok": false, "error": … }`, written
//! with [`crate::view`]: `u128`s as decimal strings, bytes (hashes,
//! accounts, headers) as hex.
//!
//! The adapters below implement [`Node`] and [`Lez`] with the generated
//! clients of `monero_node_module` and `lez_core`.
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
use std::{path::PathBuf, sync::Arc, time::Duration};

use serde_json::{json, Value};

use crate::{
    duties::{Duties, DutyEvent, DutyState},
    program_check::{self, ProgramCheck},
    view, Checkpoint, Config, Evidence, Lez, MoneroAttestation, Node, Result,
};
use monero_attestation_types::PowMode;

/// How often the worker runs the duties.
const TICK: Duration = Duration::from_secs(20);

pub trait MoneroAttestationModule: Send + 'static {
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
    fn configure(&mut self, config_json: String) -> String;
    /// The stored config.
    fn get_config(&mut self) -> String;
    /// Switch `autoDefend` (and nothing else of the config) and save it:
    /// whether the module answers disputes on its own. `{ autoDefend }`.
    fn set_auto_defend(&mut self, enabled: bool) -> String;
    /// Whether the configured attestation is the program this module sends
    /// to: `{ program, ok, code (ok|not_a_program|wrong_image_id|mutable|
    /// unreadable), reason, imageId, expected, expectedFrom
    /// (shipped|override), immutable, allowMutable }`, or null if none is
    /// configured. Checked once per attestation and settings (again while
    /// LEZ cannot be read); until it is `ok` the module sends nothing to it.
    fn program_check(&mut self) -> String;

    /// The node's height: its number of blocks.
    fn height(&mut self) -> String;
    /// The block at `height` on the node's main chain: `{ height, hash,
    /// header, txHashes, txRoot }`, the transaction hashes miner first.
    fn block(&mut self, height: u64) -> String;
    /// A transaction's inclusion evidence, from the node: the pruned
    /// transaction (`tx`), its place in its block (`inclusion`: header,
    /// transaction count and index, Merkle branch), `height`, `blockHash`,
    /// `confirmations` on the node, `borsh` (the whole as borsh, hex, for
    /// another module to decode) and, if an attestation is configured,
    /// `attested`: where that attestation places it (`{ blockHash, height,
    /// timestamp, confirmations }`), or null and `attestedError`.
    fn evidence(&mut self, txid: String) -> String;
    /// A light-client checkpoint ending at height `top`, to start an
    /// attestation program, refusing forks deeper than `max_fork_depth`
    /// blocks: its tip, and its borsh (hex), as the attestation program's
    /// `Initialize` carries it.
    fn checkpoint(&mut self, top: u64, max_fork_depth: u64) -> String;
    /// Start the configured attestation program, once, as the configured
    /// account (anyone may): from `checkpoint` (borsh, hex, as `checkpoint`
    /// gives it), or, if empty, from the node's tip (the last block, with
    /// 100 blocks' fork bound), with proofs of work checked as `pow` says:
    /// `unchecked` (a devnet's: nothing proves the headers) or a JSON
    /// `PowMode` (`{ "FraudProof": { … } }`). Refused until the program
    /// passes its check. `{ height, hash }`: the checkpoint's tip.
    fn initialize(&mut self, checkpoint: String, pow: String) -> String;

    /// An attestation program's root (`program` in hex, or empty for the
    /// configured one): its tip (`chain`), its published config and its
    /// stall history, with `program` and `configHash`, the hash a program
    /// reading it commits to, and, for the configured one, `programCheck`.
    fn attestation(&mut self, program: String) -> String;
    /// Where attestation `program` (hex, or empty for the configured one)
    /// places transaction `txid`: `{ blockHash, height, timestamp,
    /// confirmations }` as a program reading it would see them.
    fn place(&mut self, program: String, txid: String) -> String;
    /// Submit the block header at `height` to the configured attestation,
    /// as the configured account: `{ hash }`.
    fn submit_header(&mut self, height: u64) -> String;
    /// Submit up to `max_blocks` block headers the configured attestation
    /// program has not seen: `{ from, to }`, the heights sent.
    fn relay(&mut self, max_blocks: u64) -> String;
    /// A relayer's standing on attestation `program` (hex, or empty for the
    /// configured one): `relayer` in hex, or empty for the configured
    /// account. `{ relayer, staked: false }` if it has no stake, else also
    /// `amount` (string), `status` (`active`, `leaving` with `since`, or
    /// `slashed`), `pending` (claims), `claimed` and `finalized` (header
    /// claims made, and those whose finalizing added their block) and
    /// `actsFor` (the account it says it relays for, hex, or null).
    fn relayer(&mut self, program: String, relayer: String) -> String;
    /// Name the account the configured account relays for on the configured
    /// attestation (hex, or empty for none), as the configured account,
    /// which must be staked there: `{ actsFor }`.
    fn set_acts_for(&mut self, acts_for: String) -> String;

    /// What attestation `program` (hex, or empty for the configured one)
    /// holds at each height from `from` to `to` (at most 32): `[{ height,
    /// block: { hash, timestamp } | null (its main-chain block, if final),
    /// claims: [{ claim, hash, timestamp, relayer, ours, claimedAt,
    /// windowEndsAt, disputes }] }]`, the pending header claims there (a
    /// `FraudProof` attestation's; `ours`: the configured account's).
    /// Timestamps are the headers' (seconds); `claimedAt` and
    /// `windowEndsAt` the attestation's clock. Who relayed a final block is
    /// not kept: its claim record goes when it is finalized.
    fn headers(&mut self, program: String, from: u64, to: u64) -> String;
    /// Push the node's headers the configured attestation lacks, up to
    /// `to_height` (capped at the node's tip), as the configured account,
    /// then stop: claimed in the config's batches on a `FraudProof`
    /// attestation (staked first: `stake`; the duties finalize them once
    /// their windows run), submitted on an `Unchecked` one. Refused while
    /// `autoRelay` is on: the module pushes them on its own then. `{ from,
    /// to }`, the heights pushed, `[from, to)`.
    fn push_headers(&mut self, to_height: u64) -> String;
    /// Stake the configured account on the configured `FraudProof`
    /// attestation: its stake moves from the account's native balance into
    /// the program's vault. `{ amount }`.
    fn stake(&mut self) -> String;
    /// Start leaving: no new claims; `withdraw` once the delay has run and
    /// no claim is pending.
    fn unstake(&mut self) -> String;
    /// Withdraw the configured account's stake: `{ amount }`.
    fn withdraw(&mut self) -> String;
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
    fn suspicious_headers(&mut self, program: String) -> String;
    /// Challenge `claim` (hex) on the configured attestation (`program`,
    /// hex, or empty), as the configured account: posts the challenger's
    /// bond, refused unless the module finds the claim false. A person
    /// calls this, never the module on its own. From then on the module
    /// plays every round of the dispute itself if `autoDefend` is on; if
    /// not, the person answers each (`awaiting`, `respond`). A round
    /// missed (the module stopped, or `autoDefend` off, past a deadline)
    /// forfeits the bond. The dispute's status, as `dispute_status` gives
    /// it.
    fn challenge(&mut self, program: String, claim: String) -> String;
    /// The configured account's dispute on `claim` (hex) on attestation
    /// `program` (hex, or empty): `{ program, claim, challenger, role
    /// (challenger|claimant), outcome (open|won|lost|closed), rounds,
    /// roundsLeft, height, blockHash, reason, lo, hi, turn (ours|theirs),
    /// deadline, bond, note, move }`; `move` is the move it awaits from
    /// the account (`bisect`, `one_step`, `choose`, `claim_bond`,
    /// `claim_win`, `close`), or null.
    fn dispute_status(&mut self, program: String, claim: String) -> String;
    /// Every dispute the configured account is or was party to, as
    /// `dispute_status` gives each.
    fn disputes(&mut self) -> String;
    /// The open disputes that await a move from the configured account,
    /// as the last pass of the duties left them (every 20 s; `tick` runs
    /// one): `[{ ...dispute_status, move, deadline, now, timeLeft,
    /// account }]`. The account's claims under challenge, and the
    /// challenges it started, whose turn is the account's; `deadline` is
    /// until when the move can be made without forfeiting (the
    /// attestation's clock, ms; null for a claim on the other party's
    /// missed deadline), `timeLeft` ms from `now`, `account` the one that
    /// would sign. Empty with `autoDefend` on: the module answers them.
    fn awaiting(&mut self) -> String;
    /// Make the next move in the dispute on `claim` (hex) on the configured
    /// attestation `program` (hex, or empty), as the configured account:
    /// one transaction, `{ move, dispute }` (`dispute`: its status). The
    /// call of a person who answers disputes themselves; with `autoDefend`
    /// off nothing else sends a move. `challenger` (hex) names the dispute
    /// if the claim has several, else empty. Refused if no move is due.
    /// Answers `busy: ...` while the duties' pass runs: try again.
    fn respond(&mut self, program: String, claim: String, challenger: String) -> String;
    /// Run the duties once now (the worker runs them every 20 s): `{ events,
    /// errors }`.
    fn tick(&mut self) -> String;

    fn on_context_ready(&mut self, _ctx: &RustModuleContext) {}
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

/// `monero_node_module`, for the configured network.
struct NodeClient {
    network: String,
}

impl Node for NodeClient {
    fn json_rpc(&self, method: &str, params: Value) -> Result<Value> {
        let r = modules()
            .monero_node_module
            .raw_json_rpc(&self.network, method, &params.to_string())
            .map_err(|e| format!("monero_node_module: {e}"))?;
        unwrap_ok(&r)
    }

    fn endpoint(&self, path: &str, body: Value) -> Result<Value> {
        let r = modules()
            .monero_node_module
            .raw_endpoint(&self.network, path.trim_start_matches('/'), &body.to_string())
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
}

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
        // The configured account pays, with the wallet's default fees. The
        // wallet simulates the transaction first and refuses one that would
        // revert; it answers `{ success, tx_hash, error, … }` once the
        // sequencer took it.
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
        // one wrote, and its nonce.
        if !lez.poll_transaction_status_with_timeout(&hash, LEZ_TIMEOUT).map_err(|e| format!("lez_core: {e}"))? {
            return Err(format!("lez_core: transaction {hash} not included"));
        }
        let tx = lez.get_transaction(&hash).map_err(|e| format!("lez_core: {e}"))?;
        let tx: Value = serde_json::from_str(&tx).unwrap_or(Value::Null);
        if tx["receipt"]["success"].as_bool() == Some(false) {
            return Err(format!("lez_core: transaction {hash} reverted: {}", tx["receipt"]));
        }
        Ok(sent)
    }

    fn account(&self, id: &str) -> Result<Value> {
        let r = modules().lez_core.get_account_public(id).map_err(|e| format!("lez_core: {e}"))?;
        // Empty for a missing account and for any wallet error alike (FFI
        // error 1 while no wallet is open, 10 for an account the sequencer
        // does not have): `Lez::account`'s Null.
        if r.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&r).map_err(|e| e.to_string())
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
    config: Config,
    path: Option<PathBuf>,
    /// The config as the worker reads it.
    shared: Arc<Mutex<Config>>,
    /// The duties' memory, saved under the persistence path.
    duties: Arc<Mutex<Duties>>,
    /// The duties' state as last left, for reads while `duties` is held.
    seen: Arc<Mutex<DutyState>>,
    /// The configured attestation's program check, shared with the worker.
    check: Arc<Mutex<Option<ProgramCheck>>>,
    worker: bool,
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
    let c = match program_check::kept_or_new(
        kept.as_ref(),
        &LezClient { refuse: None, payer: String::new() },
        &program,
        config,
    ) {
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

fn chain_of(config: &Config, check: &Option<ProgramCheck>) -> MoneroAttestation<NodeClient, LezClient> {
    MoneroAttestation {
        node: NodeClient { network: config.network.clone() },
        lez: LezClient { refuse: refusal(check, config), payer: config.account.clone() },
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

/// One pass of the duties, if there is anything to do: relaying or
/// watching on, or a dispute open.
fn tick_once(
    config: &Config,
    duties: &Mutex<Duties>,
    seen: &Mutex<DutyState>,
    check: &Mutex<Option<ProgramCheck>>,
) -> Result<(Vec<DutyEvent>, Vec<String>)> {
    if config.attestation.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut d = duties.lock().map_err(|e| e.to_string())?;
    let open = d.state.disputes.iter().any(|e| e.outcome == crate::duties::Outcome::Open);
    let owns = !d.state.own.is_empty();
    if !(config.auto_relay || config.auto_watch || open || owns) {
        return Ok((Vec::new(), Vec::new()));
    }
    let check = ensure_check(config, check);
    let out = chain_of(config, &check).tick(&mut d);
    if let Ok(mut seen) = seen.lock() {
        *seen = d.state.clone();
    }
    Ok(out)
}

/// What a call that needs the duties says while the worker holds them.
const BUSY: &str =
    "busy: the module's duties are running (a transaction waits for its block); try again in a few seconds";

impl MoneroAttestationModuleImpl {
    fn chain(&self) -> MoneroAttestation<NodeClient, LezClient> {
        chain_of(&self.config, &ensure_check(&self.config, &self.check))
    }

    /// `f` on the duties, if no one else holds them; else refused, [`BUSY`].
    ///
    /// The worker holds them for a whole pass of its duties, and a pass
    /// waits on lez_core, whose answers come through this, the main,
    /// thread: waiting here for the lock would never end. So would a call
    /// that comes in while this thread waits on lez_core with the lock held
    /// (its event loop runs meanwhile).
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

    /// Check, save and use `config`.
    fn store_config(&mut self, config: Config) -> Result<()> {
        config.check()?;
        if let Some(path) = &self.path {
            std::fs::write(path, serde_json::to_string_pretty(&config).expect("serializable"))
                .map_err(|e| format!("cannot save the config: {e}"))?;
        }
        if let Ok(mut shared) = self.shared.lock() {
            *shared = config.clone();
        }
        self.config = config;
        Ok(())
    }

    /// The claim `claim` (hex) on `program` (hex, or the configured).
    fn claim_of(&self, program: &str, claim: &str) -> Result<(crate::AccountId, crate::AccountId)> {
        Ok((self.program(program)?, crate::hash(claim).map_err(|e| format!("claim: {e}"))?))
    }

    /// `program` in hex, or the configured attestation if empty.
    fn program(&self, program: &str) -> Result<crate::AccountId> {
        if program.is_empty() {
            self.config.attestation()
        } else {
            crate::hash(program).map_err(|e| format!("program: {e}"))
        }
    }

    fn evidence_json(&self, e: &Evidence) -> Result<Value> {
        let mut v = json_of(e)?;
        v["borsh"] = Value::String(hex::encode(borsh::to_vec(e).map_err(|e| e.to_string())?));
        if !self.config.attestation.is_empty() {
            let tx_hash = e.tx.parse().map_err(|e| format!("{e:?}"))?.hash;
            match self.config.attestation().and_then(|a| self.chain().place(&a, &tx_hash, &e.inclusion)) {
                Ok(placed) => v["attested"] = inclusion_json(&placed),
                Err(error) => {
                    v["attested"] = Value::Null;
                    v["attestedError"] = Value::String(error);
                }
            }
        }
        Ok(v)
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

impl MoneroAttestationModule for MoneroAttestationModuleImpl {
    fn on_context_ready(&mut self, ctx: &RustModuleContext) {
        let base = PathBuf::from(&ctx.instance_persistence_path);
        let path = base.join("monero_attestation.json");
        if let Some(c) = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str(&s).ok()) {
            self.config = c;
        }
        self.path = Some(path);
        *self.shared.lock().expect("not poisoned") = self.config.clone();
        // Disputes survive a restart: the duties are saved on every move.
        let loaded = Duties::load(Some(base.join("duties.json")));
        *self.seen.lock().expect("not poisoned") = loaded.state.clone();
        *self.duties.lock().expect("not poisoned") = loaded;
        // The attestation's program check, once LEZ answers (again on each
        // call until it does).
        ensure_check(&self.config, &self.check);
        if self.config.auto_relay || self.config.auto_watch || self.config.auto_defend {
            eprintln!(
                "monero_attestation_module: account {} signs on its own (autoRelay {}, autoDefend {}, autoWatch {}): a hot wallet",
                self.config.account, self.config.auto_relay, self.config.auto_defend, self.config.auto_watch
            );
        }
        if !self.worker {
            self.worker = true;
            let (shared, duties, seen, check) =
                (Arc::clone(&self.shared), Arc::clone(&self.duties), Arc::clone(&self.seen), Arc::clone(&self.check));
            std::thread::spawn(move || loop {
                std::thread::sleep(TICK);
                let config = match shared.lock() {
                    Ok(c) => c.clone(),
                    Err(_) => return,
                };
                match tick_once(&config, &duties, &seen, &check) {
                    Ok((events, errors)) => {
                        emit(&events);
                        for e in errors {
                            eprintln!("monero_attestation_module: duties: {e}");
                        }
                    }
                    Err(e) => eprintln!("monero_attestation_module: duties: {e}"),
                }
            });
        }
    }

    fn configure(&mut self, config_json: String) -> String {
        let config: Config = match serde_json::from_str(&config_json) {
            Ok(c) => c,
            Err(e) => return err(format!("bad config: {e}")),
        };
        if let Err(e) = self.store_config(config) {
            return err(e);
        }
        reply(json_of(&ensure_check(&self.config, &self.check)))
    }

    fn set_auto_defend(&mut self, enabled: bool) -> String {
        let config = Config { auto_defend: enabled, ..self.config.clone() };
        reply(self.store_config(config).map(|()| json!({ "autoDefend": enabled })))
    }

    fn get_config(&mut self) -> String {
        reply(serde_json::to_value(&self.config).map_err(|e| e.to_string()))
    }

    fn program_check(&mut self) -> String {
        reply(json_of(&ensure_check(&self.config, &self.check)))
    }

    fn height(&mut self) -> String {
        reply(self.chain().height().map(Value::from))
    }

    fn block(&mut self, height: u64) -> String {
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

    fn evidence(&mut self, txid: String) -> String {
        reply(self.chain().evidence(&txid).and_then(|e| self.evidence_json(&e)))
    }

    fn checkpoint(&mut self, top: u64, max_fork_depth: u64) -> String {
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

    fn initialize(&mut self, checkpoint: String, pow: String) -> String {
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

    fn attestation(&mut self, program: String) -> String {
        let run = || {
            let configured = program.is_empty();
            let program = self.program(&program)?;
            let head = self.chain().head(&program)?;
            let mut v = json_of(&head)?;
            v["program"] = Value::String(hex::encode(program));
            v["configHash"] = Value::String(hex::encode(head.config.hash()));
            if configured {
                v["programCheck"] = json_of(&ensure_check(&self.config, &self.check))?;
            }
            Ok(v)
        };
        reply(run())
    }

    fn place(&mut self, program: String, txid: String) -> String {
        let run = || {
            let program = self.program(&program)?;
            let chain = self.chain();
            let e = chain.evidence(&txid)?;
            let tx_hash = crate::hash(&txid)?;
            Ok(inclusion_json(&chain.place(&program, &tx_hash, &e.inclusion)?))
        };
        reply(run())
    }

    fn submit_header(&mut self, height: u64) -> String {
        reply(self.chain().submit_header(height).map(|h| json!({ "hash": hex::encode(h) })))
    }

    fn relay(&mut self, max_blocks: u64) -> String {
        reply(self.chain().relay(max_blocks).map(|(from, to)| json!({ "from": from, "to": to })))
    }

    fn relayer(&mut self, program: String, relayer: String) -> String {
        let run = || {
            let program = self.program(&program)?;
            let relayer = if relayer.is_empty() {
                self.config.account_id()?
            } else {
                crate::hash(&relayer).map_err(|e| format!("relayer: {e}"))?
            };
            Ok(crate::relayer_json(&relayer, self.chain().relayer(&program, &relayer)?.as_ref()))
        };
        reply(run())
    }

    fn set_acts_for(&mut self, acts_for: String) -> String {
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

    fn push_headers(&mut self, to_height: u64) -> String {
        let run = || {
            if self.config.auto_relay {
                return Err("autoRelay is on: the module pushes headers on its own".to_string());
            }
            let chain = self.chain();
            let (from, to) = self.with_duties(|d| chain.push_headers(d, to_height))?;
            Ok(json!({ "from": from, "to": to }))
        };
        reply(run())
    }

    fn stake(&mut self) -> String {
        reply(self.chain().stake().map(|a| json!({ "amount": a.to_string() })))
    }

    fn unstake(&mut self) -> String {
        reply(self.chain().unstake().map(|()| Value::Null))
    }

    fn withdraw(&mut self) -> String {
        reply(self.chain().withdraw().map(|a| json!({ "amount": a.to_string() })))
    }

    fn headers(&mut self, program: String, from: u64, to: u64) -> String {
        let run = || {
            let program = self.program(&program)?;
            let me = self.config.account_id().ok();
            let found = self.chain().headers(&program, from, to)?;
            Ok(Value::Array(found.iter().map(|h| h.to_json(me.as_ref())).collect()))
        };
        reply(run())
    }

    fn suspicious_headers(&mut self, program: String) -> String {
        let run = || {
            let program = self.program(&program)?;
            let found = self.chain().suspicious(&program)?;
            Ok(Value::Array(found.iter().map(|s| s.to_json()).collect()))
        };
        reply(run())
    }

    fn challenge(&mut self, program: String, claim: String) -> String {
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

    fn dispute_status(&mut self, program: String, claim: String) -> String {
        let run = || {
            let (program, claim) = self.claim_of(&program, &claim)?;
            let chain = self.chain();
            self.read_duties(|d| chain.dispute_status(d, &program, &claim))
        };
        reply(run())
    }

    fn disputes(&mut self) -> String {
        let run = || {
            let chain = self.chain();
            self.read_duties(|d| {
                let ids: Vec<_> = d.state.disputes.iter().map(|e| (e.claim, e.challenger)).collect();
                ids.iter().map(|id| chain.dispute_json(d, id)).collect::<Result<Vec<_>>>().map(Value::Array)
            })
        };
        reply(run())
    }

    fn awaiting(&mut self) -> String {
        let chain = self.chain();
        reply(self.read_duties(|d| chain.awaiting(d)))
    }

    fn respond(&mut self, program: String, claim: String, challenger: String) -> String {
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

    fn tick(&mut self) -> String {
        let run = || {
            let (events, errors) = {
                let chain = self.chain();
                self.with_duties(|d| Ok(chain.tick(d)))?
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
