# monero_attestation_module

Monero on LEZ as a Logos core module, written in Rust. A state attestation
program is a Monero light client on LEZ: anyone submits block headers to it,
and other programs read from it which blocks are on Monero's main chain. This
module does the generic work around one, for any program that reads it: the
zXMR bridge ([`zxmr_module`](https://github.com/marclawclaw/zxmr/tree/master/module))
or a token sale that takes XMR
([logos-xmr-fundraise](https://github.com/marclawclaw/logos-xmr-fundraise)).

| Depends on | For |
|---|---|
| `monero_node_module` | blocks, headers and transactions from monerod (`raw_json_rpc`, `raw_endpoint`) |
| `lez_core` | `send_generic_public_transaction` of relayed headers, `get_account_public` for an attestation's root and records |

It knows nothing of the programs that read the attestation. Their own
clients build their proofs on top of its evidence: `zxmr_module` asks it for
a transaction's evidence, then adds the payment proof, key images and the
rest the bridge checks.

## Contract

Every method returns `{ "ok": true, "result": … }` or `{ "ok": false, "error": … }`.
Values are serde's JSON of the Rust types with `u128`s as decimal strings and
bytes (hashes, accounts, headers) as hex (`src/view.rs`).

* Config: `configure({ network, account, attestation, autoRelay,
  autoDefend, autoWatch, batch })` (network `mainnet`|`stagenet`|`testnet`|`regtest`;
  `account`, the LEZ account that signs relayed headers, claims and dispute
  moves, and `attestation`, the program `relay` feeds and `attestation("")`
  reads, in hex; either may be empty; `autoRelay`, `autoDefend` and
  `autoWatch`, off by default: below; `batch`, headers per `ClaimHeaders`, 0 for 8, at most
  16 (16 keep `lez_core` for twice as long, some 45 s on a 4-core machine, past the 30 s a read waits); `expectedImageId` and `allowMutable`, for a devnet's own build:
  below), `get_config`. `configure` returns the program check. `set_auto_defend(enabled)`
  and `set_auto_relay(enabled)` switch `autoDefend` or `autoRelay` alone and
  save it (`{ autoDefend }`, `{ autoRelay }`): `configure` replaces the whole
  config, and a missing flag reads as off.
* The program check: `program_check()`, also `programCheck` in
  `attestation("")`. Once the attestation is known (startup,
  `configure`), the module reads its header from LEZ's program loader and
  passes it only if its image id is the reviewed build's it ships with
  (`ATTESTATION_IMAGE_ID`, CI's reproducible Docker build at the release)
  and it is immutable. `{ program, ok, code (ok|not_a_program|
  wrong_image_id|mutable|unreadable), reason, imageId, expected,
  expectedFrom (shipped|override), immutable, allowMutable }`. Until it is
  `ok`, every transaction to the attestation is refused with `reason`;
  reads still work. A devnet that deploys its own build sets
  `expectedImageId` (hex) and, if it redeploys in place, `allowMutable`;
  the check reports both and is never skipped. See the repository README,
  "How to verify the attestation program on LEZ".
* From the node: `height()`; `block(height)` (`{ height, hash, header,
  txRoot, txHashes }`, the miner transaction first); `evidence(txid)`: the
  pruned transaction (`tx`), its place in its block (`inclusion`: header,
  transaction count, index and Merkle branch), `height`, `blockHash`,
  `confirmations` on the node, `borsh` (all of it as borsh, hex: what
  `zxmr_module` decodes) and, with an attestation configured, `attested`:
  where it places the transaction (`{ blockHash, height, timestamp,
  confirmations }`) or null and `attestedError`;
  `checkpoint(top, max_fork_depth)`: the tip and the borsh an attestation
  program's `Initialize` carries; `initialize(checkpoint, pow)` sends it, as the
  configured account (anyone may): `checkpoint` that borsh as hex, or empty for
  the node's last block with a fork bound of 100, `pow` `unchecked` (a
  devnet's) or a `PowMode` as JSON; the message goes to the account's own
  actor, which hands it to the root, because `lez_core` cannot attach the
  root PDA's evidence. Returns the checkpoint's tip `{ height, hash }`.
* Attestations: `attestation(program)` (hex, or empty for the configured
  one): its root (the tip and fork bound, `chain`; its published `config`;
  its `stalls` history), with `program` and `configHash`, the hash a program
  reading it commits to; `place(program, txid)`: where it places a
  transaction, as a program reading it would see it.
* Pushing by hand: `push_headers(to_height)` starts pushing the headers the
  configured attestation lacks up to `to_height` (capped at the node's
  tip), as the configured account, then stops: `ClaimHeaders` in the
  config's batches on a `FraudProof` attestation (the account staked
  first, `stake`; the duties finalize them once their windows run),
  `Submit` on an `Unchecked` one. Refused while `autoRelay` is on (but
  `autoRelay` can be switched on while a push runs, below). **It is
  a job** ([below](#concurrency-and-long-calls)): the push runs on a thread
  of its own and the call answers at once with `{ job, total, status }`
  (`total`: the headers to push, null if the plan is still being read). If
  the push cannot start (not staked, the attestation not checked) that is
  the call's error; while one runs, a second answers `{ ok: false, error:
  "a push is running", status }`.
  `push_status()` is its progress, a read from memory: `{ job, state (idle|
  planning|running|done|failed|cancelled), running, cancelling, total, sent,
  remaining, transactions, failed, lastError, startedAt, finishedAt,
  elapsedMs, rate, recentRate, etaMs, heightsDone: { from, to },
  dutiesRunning, auto, autoRelay }` (`auto` and `autoRelay`: v0.3.11, below).
  `total`, `sent` and `remaining` count headers; `transactions` the header
  transactions sent (a `ClaimHeaders` batch is one); `failed` the
  transactions that failed (the push stops at the first, its error is
  `lastError`); `rate` headers a second since the start; `recentRate`
  headers a second over the last 60 s, null until 3 transactions are sent
  and 10 s have passed; `etaMs` the time left **at the recent rate**, not
  the average since the start (a push that slows would show a time left
  that only grows), null until there is a recent rate, when it is 0 (the
  push sends nothing) and when no push runs; a view shows it rounded and
  does not redraw it at every poll;
  `heightsDone` the heights pushed so far, `[from, to)`; times are
  wall-clock ms. After the push ends it is the last push's, until the next.
  `push_cancel()` stops it after the transaction in flight (`{ cancelled,
  status }`); what was sent stays sent, and the next `push_headers` goes on
  from it.
* Relaying: `relay(max_blocks)` submits the headers the configured
  attestation has not seen, up to `max_blocks` (`{ from, to }`, the heights
  sent; anyone may); `submit_header(height)` sends one (`{ hash }`). Each
  header is one transaction, signed by the configured account, which waits
  for its block before the next. `relay` answers when the last is in its
  block: for more than a few headers use `push_headers`. Both are refused
  while a push runs.
* Heights: `headers(program, from, to)` (`program` hex, or empty for the
  configured one; at most 32 heights, lowest first): `[{ height, block,
  claims }]`. `block` is the main chain's block there if final (`{ hash,
  timestamp }`, the header's seconds) or null; `claims` the pending header
  claims there, a `FraudProof` attestation's: `{ claim, hash, timestamp,
  relayer, ours (the configured account's), claimedAt, windowEndsAt
  (the attestation's clock; null while a dispute pauses the window),
  disputes }`. A final block's claim record goes when it is finalized, so
  who relayed it is not kept; an `Unchecked` attestation records no relayer.
* Relayers (a `FraudProof` attestation's): `relayer(program, relayer)`
  (`program` and `relayer` hex, or empty for the configured attestation and
  account): `{ relayer, staked: false }` if it has no stake (never staked,
  or withdrew: the counts go with the record), else also `amount` (decimal
  string), `status` (`active`, `leaving` with `since`, or `slashed`),
  `pending` (its open claims), `claimed` (header claims it made),
  `finalized` (header claims whose finalizing added their block) and
  `actsFor` (the account it says it relays for, hex, or null).
  `set_acts_for(acts_for)` (hex, or empty for none) sets that account for
  the configured account, which must be staked on the configured
  attestation: one `SetActsFor` transaction, signed by it (`{ actsFor }`).
  `actsFor` is the relayer's half of a link: a program that credits
  relaying (zXMR's markets and vaults) lists its relayers on its own
  records, and counts a relayer only when both name each other.

* Fraud-proof duties (a `FraudProof` attestation's; `src/duties.rs`,
  design in [docs/fraud-proofs.md](../docs/fraud-proofs.md#watching-and-disputes-in-the-module)):
  * `stake()`, `unstake()`, `withdraw()`: the configured account's stake
    on the configured attestation (`{ amount }` for stake and withdraw).
  * With `autoRelay`, a worker (every 20 s) claims the node's next headers
    in one `ClaimHeaders` (claiming the seed's cache first), finalizes
    them with `FinalizeAll` once their windows have run. On an `Unchecked`
    attestation it submits headers instead. **`autoRelay` can be switched
    on or off at any time, a push running or not.** While a push job runs,
    the push is the one sender of headers: the worker's pass relays and
    finalizes nothing, and reads little (below). When the push ends (done,
    failed or cancelled) the next pass goes on from the attestation's tip,
    with what the push claimed in the duties. Switching `autoRelay` off
    does not stop a push; `push_cancel` does.
  * **A catch-up.** When `autoRelay` is on and the attestation lacks more
    than a batch (a fresh node, a restart, a stake made late), the pass does
    not claim a batch and wait 20 s: it starts the same push job that
    `push_headers` runs (`push_status`'s `auto` is true) and the job claims
    batch after batch, as fast as the transactions go, until the attestation
    is level; then the duties go back to one batch a pass. Its progress is
    `push_status`'s (`sent`, `total`, `recentRate`, `etaMs`). While it runs,
    the job finalizes the claims whose windows ran, between its
    transactions (a `FinalizeAll` from another thread would make the claim it
    builds stale), and the pass finalizes nothing and reads the trickle below,
    but still answers disputes (`autoDefend`), refreshes and watches as it
    does during a push. Switching `autoRelay` off stops it after the
    transaction in flight; `push_cancel` stops it too (and `autoRelay` then
    claims one batch a pass until it is switched off and on); `push_headers`
    while it runs is refused, as a second push. A failure (LEZ or the node
    not answering, a refused transaction) ends the job and `autoRelay` waits
    before the next: 20 s, doubling to 5 min a failure in a row (a failure
    after progress counts as the first); the passes in between finalize,
    defend and watch, and claim nothing. `push_status`'s `autoRelay` says what
    it is doing, from memory, without calling LEZ or the node: `{ enabled,
    state, why, reason, error, behind, failures, nextInMs, held, at }`,
    `state` one of `off`, `starting`, `level`, `relaying`, `catching_up`,
    `waiting`, `retrying`; for `waiting`, `why` is `no_account`,
    `no_attestation`, `wallet_closed`, `attestation_unreadable`,
    `program_refused`, `not_staked`, `stake_not_active`, `node_unreachable` or
    `manual_push`, and `reason` its words (not staked: "the configured
    account is not staked on the attestation (call stake)"); `retrying`
    has `error`, `failures` and `nextInMs`. The wallet's being closed is found
    with one more bounded read of the wallet's accounts.
  * **Finalizing, and `autoRelay.finalize`.** A pass (or the catch-up,
    between its transactions) finalizes the own claims whose windows ran in
    one `FinalizeAll` of at most 6 claims, the oldest first (about 2.2M
    cycles: under LEZ's per-block target of 5M, not just its 10M cap). When
    the wallet refuses a send because its simulation runs out of cycles
    (`wallet FFI error 26`, `SimulatedRevert`, "cycle budget": nothing is sent
    then, and no fee paid) the same pass sends it again with half the claims,
    down to one, and the size that went through is where the next pass starts
    (doubling after each full batch, up to 6); it is kept in memory, so a
    restart starts from 6. Any other error is not tried again in the pass.
    `push_status`'s `autoRelay.finalize` is `null` while finalizing works,
    else `{ error, failures, since, waiting, batch }` (the last error, the
    passes in a row that failed, when the first did (ms), the claims ready,
    and the claims the next `FinalizeAll` holds): `autoRelay.state` says
    nothing of it, so a view shows "headers are not being finalized" and
    `error` when it is not null.
  * **What a pass reads.** `lez_core` answers one call at a time, so each
    read the pass makes waits behind the transaction in flight, and the
    push's next transaction waits behind the reads (it steps aside for
    them). The pass therefore reads only what can still change, and a
    bounded number of records:
    * an own claim whose challenge window ran undisturbed cannot be
      challenged any more: it is read no more until it is finalized (or,
      to see that another finalized it, every 10 minutes). A claim read as
      final is forgotten (a record not found twice in two passes counts as
      final, since a failed read is also a `null`). Each claim carries
      when it was claimed, so a push's claims need no read to know when
      their windows end.
    * the claims read in a pass are the most urgent (a dispute open, a
      window just run) and then those read longest ago, at most 64 a pass
      (4 while a push runs). With `k` claims in their windows a pass is `k`
      reads (up to 64), not one for each claim ever made.
    * the watch reads the index of each height from the fork bound below
      the tip to the first empty height above it (and the cache claims'), at
      most 32 a pass (4 while a push runs), going on where the last pass
      stopped; it does not read the account's own claims, nor a claim found
      true before.
    * while a push runs the pass does not finalize or relay; a dispute's
      move is still sent (`autoDefend`: a stake is at risk), through the
      send lane like the push's.
  * With `autoDefend` (**off by default**), the worker also answers
    disputes: it **defends** the account's claims (bisects with its own
    RandomX run, sends the one-step witness, claims the bond of a
    challenger past its deadline) and plays the disputes the account
    started (chooses, claims the win of a claimant past its deadline,
    takes the bond back when the claim closed first). Each move is a LEZ
    transaction from the account. **Without it, no transaction for a
    dispute is sent unless a person calls `respond`**: the worker only
    reads the disputes (a challenge of the account's claim is recorded and
    announced as `dispute_changed`) and notes the move each awaits. A
    claim defended too late, or a dispute left past its deadline,
    forfeits the stake or the bond.
  * With `autoWatch`, the worker checks every pending claim against
    RandomX and the node and emits `fraud_detected` (an entry of
    `suspicious_headers`) once per false claim. It never challenges.
  * `suspicious_headers(program)` (hex, or empty): `[{ program, claimHash,
    kind, height, blockHash, relayer, reason, challengeable,
    challengeClaim, windowEndsAt, challengeBond, challengers }]`. `reason`
    is `invalid_pow` or `invalid_cache` (challengeable), `forged_cache`
    (challenge `challengeClaim`, its cache claim) or `not_on_main_chain`
    (a valid proof of work off the node's chain: not challengeable, no
    fraud proof can show it; the attestation's heaviest-chain rule and
    fork bound handle it).
  * `challenge(program, claim)`: **a person's call, never the module's
    own.** It posts the challenger's bond from the configured account and
    is refused unless the module finds the claim false. From then on the
    module plays every round of the dispute itself if `autoDefend` is on,
    until it is won, lost or closed; with it off, the person answers each
    move (`awaiting`, `respond`). **A round missed forfeits the bond**: if
    the module is stopped, or cannot reach LEZ, or `autoDefend` is off and
    the person does not respond, past a move's deadline (the attestation's
    response window), the claimant wins by timeout. Returns the dispute's
    status.
  * `dispute_status(program, claim)`, `disputes()`: `{ program, claim,
    challenger, role (challenger|claimant), outcome
    (open|won|lost|closed), rounds, roundsLeft, height, blockHash, reason,
    lo, hi, turn (ours|theirs), deadline, bond, note, move }`. `move` is
    the move the dispute awaits from the account, as the last pass
    found it: `bisect`, `one_step` (as claimant), `choose` (as
    challenger), `claim_bond` (a challenger past its deadline), `claim_win`
    (a claimant past its deadline), `close` (the claim closed first), or
    null. A `dispute_changed` event carries it on every move.
  * `awaiting()`: the open disputes that await a move from the account,
    as the last pass (every 20 s, or `tick`) left them: each as
    `dispute_status`, with `move`, `deadline` (until when the move can be
    made without forfeiting: the attestation's clock, ms; null for a
    claim on the other party's missed deadline), `now`, `timeLeft` (ms)
    and `account` (the one that would sign). Its claims under challenge,
    and the challenges it started, whose turn is the account's. Empty
    with `autoDefend` on.
  * `respond(program, claim, challenger)`: **a person's call**: make the
    next move in the dispute on `claim` as the configured account, one
    transaction. `challenger` (hex) names the dispute if the claim has
    several, else empty. `{ move, dispute }`; refused if no move is due
    (e.g. it is the other party's turn). Works with `autoDefend` on or
    off.
  * `tick()`: run the duties now; `{ events, errors }`.
  * Disputes survive a restart: the duties save `duties.json` in the
    instance's persistence directory on every move.
  * So do the account's claims, those included whose transaction landed
    while the module was killed or after its send was given up: LEZ has
    them and `duties.json` does not. The first pass looks for them in LEZ's
    index of pending claims, and each batch looks at the height it starts
    from. They are then defended, finalized and built on like the others.
  * While the module's own pass of the duties runs (it waits for each
    transaction's block), `challenge`, `respond` and `tick` answer `busy: …`
    at once: try again a few seconds later. `dispute_status`, `disputes` and
    `awaiting` answer meanwhile from the state the last pass left. (A push
    does not hold the duties: it works on a copy and merges what it claimed
    back between two transactions, so `challenge` and `respond` work during
    a push.)
  * An account the module signs with on its own (`autoRelay` or
    `autoDefend`) is a **hot wallet**: the stake, and a bond, are at risk if it
    misbehaves or stops.

A header is sent as a `Submit` to the attestation's root: a dry run of
`Attestation::submit_header` on the records fetched from LEZ gives the claims
it carries, and the transaction declares the root, the account (signing) and
each claimed record, all under the attestation program. The message is dated
five seconds back, as the program accepts it in blocks stamped within two
minutes after its time.

## Who may call

Logos lets any installed module call any other, and this module holds the key of the account that
relays, stakes and answers disputes. So **every method asks its caller first**
(`rust-lib/src/gate.rs`): one table over every exported method, no wildcard, tested against the
contract in `glue.rs` (a method without a line, a line without a method, or a method that does not
begin with its `gate!` is a failing test). A caller that cannot be named, and a method the table
does not list, are refused.

| Methods | Who |
|---|---|
| `get_config`, `program_check`, `height`, `block`, `evidence`, `checkpoint`, `attestation`, `place`, `relayer`, `headers`, `suspicious_headers`, `dispute_status`, `disputes`, `awaiting`, `push_status` | any caller (reads) |
| `configure` | `zxmr_module` (sets the relayer's `account`), `zxmr_ui_backend` (the Relay pages) |
| `set_auto_defend`, `initialize`, `push_headers`, `push_cancel`, `stake`, `unstake`, `withdraw`, `challenge`, `respond`, `step_aside` | `zxmr_ui_backend` (the Relay and Deploy pages; `step_aside` while a person selects an account) |
| `set_auto_relay`, `submit_header`, `relay`, `set_acts_for`, `tick` | the host only (no module calls them today) |

Who calls what was read in `zxmr` and in `logos-xmr-fundraise`, which calls none of it. Names are
exact (`zxmr_ui_backend_x` is not `zxmr_ui_backend`), and a name is the caller's module identity
as Logos presents it (`logos_rust_sdk::current_caller()`).

**The host.** A shell (`logoscore`, `logosctl`) presents the host's anchor, which carries no name.
It is refused for everything but the reads, because the same anchor is what another app's screen
presents on a Basecamp that gives its plugins the host's identity. A server relayer driven from a
shell sets `MONERO_ATTESTATION_ALLOW_HOST=1` in the environment of the node's process (read once,
when the module starts; module processes inherit the daemon's environment); then the host may call
the sending methods too. Only `1` allows. Never set it in an app's own run. A refusal is
`{ "ok": false, "error": "monero_attestation_module refused <method>: ..." }` and a line in the log.

## Concurrency and long calls

**v0.3.8: a call never holds up another.** Until v0.3.7 the module was a
Logos `concurrency: "single"` module (the default): the host runs all of
such a module's calls on its one event loop, one at a time, so a call that
waits holds every other call. `push_headers` of 1,836 headers, a LEZ
transaction each (about a second, as the wallet simulates, sends and waits
for the block), held the module for half an hour: `headers` and every other
call timed out at 30 s, and `push_headers` itself at 600 s. (It also is why
v0.3.6's duties could lock the module up: a call on the event loop waited
for a worker that waited for the event loop.) The module is now
`"concurrency": "multi"` in `metadata.json`: every call runs on a thread of
its own, the methods take `&self`, and the module's shared state is behind
mutexes that are held to copy or to replace something small, **never across
a call to monerod or to LEZ**:

* `config`: copied by each call; replaced by `configure`.
* `duties` (the duties' memory): held by the worker for a pass, and by
  `challenge`, `respond` and `tick` with `try_lock`, so these answer `busy:
  …` instead of waiting. The reads (`dispute_status`, `disputes`,
  `awaiting`) never wait for it: they read `seen`, a copy of the state as
  the last pass or call left it.
* the push job's status: held for a few numbers; `push_status` reads
  nothing else.
* the program check: held to copy or store it, not while LEZ answers.
* the send lane ([bounded](#calls-to-other-modules-are-bounded) since v0.3.9):
  one transaction at a time is sent by the module (send,
  block, receipt), whoever sends it (the push job, the duties, `stake`,
  `respond`, …), because the wallet takes the signer's nonce at the send and
  the next transaction is built on what the last wrote. Reads do not take
  it.

**The calls, and how each behaves**

| Call | Behaviour |
|---|---|
| `push_headers(to_height)` | A job: starts a thread and answers at once (it waits up to 3 s for the plan, so a push that cannot start says why). `push_status()` reads it, `push_cancel()` stops it after the transaction in flight. One at a time. |
| `push_status()`, `push_cancel()` | Memory only: instant (`autoRelay`'s state too). |
| `step_aside(ms)` | Memory only: instant. The header transactions wait for a person, from the next one (below). |
| `headers`, `attestation`, `relayer`, `place`, `evidence`, `suspicious_headers`, `program_check`, `height`, `block`, `checkpoint`, `get_config` | Reads: answer during a push or a pass of the duties (`lez_core`'s limit below). |
| `dispute_status`, `disputes`, `awaiting` | Reads of the duties' last state: instant, also while the worker holds the duties. |
| `stake`, `unstake`, `withdraw`, `set_acts_for`, `initialize`, `submit_header` | One transaction (about a block's time, up to 180 s if the sequencer stalls), on the caller's own thread: they hold up no other call. They wait their turn for the send lane. `submit_header` is refused while a push runs. |
| `relay(max_blocks)` | One transaction a header, on the caller's thread; for more than a few use `push_headers`. Refused while a push runs. |
| `challenge`, `respond` | One transaction (or a few), on the caller's thread; `busy: …` at once if the duties' pass holds the duties; fine during a push. |
| `tick()` | A pass of the duties, on the caller's thread; `busy: …` while the worker's pass runs. |
| `configure`, `set_auto_defend`, `set_auto_relay` | Write the config file: instant (the program check `configure` returns is a few reads). `autoRelay` may be switched while a push runs. |

**The duties' worker** is a thread of its own, and no call waits for it: the
calls that need the duties answer `busy: …`, the others read their last
state. It sends through the same lane, and (like the push) steps aside for
reads.

**`lez_core`'s limit.** `lez_core` is itself a `"single"` module, and its
wallet is behind one mutex that a `send` holds while it simulates and sends: every
read of an account (`get_account_public`) behind a send waits for it. There is
no other read path: the module has no sequencer endpoint of its own,
`lez_core`'s wallet owns it. The module does **not** wait for the block with
`lez_core`'s `poll_transaction_status`, which holds that mutex for the whole wait
(15 s to 5 min: nothing else is answered meanwhile, the LEZ App's reads and the
other modules' included). It reads the nonces of the accounts that sign the
transaction (and the payer's) before the send, then every 2 s from its own
thread, with `get_account_public`, a short call, until one is above what it was
(`rust-lib/src/inclusion.rs`): a block advances the nonces of a transaction's
signers when it includes it, also when the program refuses it there. `get_transaction`,
asked once after, says how it went, when `lez_core` runs the sequencer itself
(it answers nothing otherwise: the transaction is then taken as done). So a read
that arrives during a push waits for **the one send in flight** (about a second),
not for its block: the push (and the duties) step aside, waiting up to 3 s before
each send while a read is in flight. A sequencer that stalls (a transaction
waits up to 180 s for its block) no longer stalls those reads: the module's own
send waits, from its thread.

## Calls to other modules are bounded

**v0.3.9: no call into `lez_core` or `monero_node_module` waits for good.**
The SDK's call has a timeout (the protocol's, 20 s, or the call's own), but
the module does not rely on it alone: every call out goes through a guard
(`src/guard.rs`) that runs it on a helper thread and waits for the answer for
at most the call's limit (reads 30 s; a transaction 420 s, over `lez_core`'s
own 180 s to send and 180 s for the block). If the time is up the caller gets
an error, "lez_core: no answer within 30 s (get_account_public)", and goes
on; the helper is left to end when the call ends, and is counted until it
does. While 64 calls to one module are outstanding it is taken as not
answering and calls to it fail at once, without a thread each, until some end
(the SDK's own timeout ends them, in practice).

* **The send lane** (one transaction at a time, by the wallet's nonce) is
  held by the caller for one send, for no longer than the send's limit; a
  send waits for it up to 120 s and then says "another transaction has been
  in flight for over 120 s". A send whose reply is lost frees the lane when
  its caller gives up, not when (if ever) the call ends. (The transaction may
  still land late; the next send is built on what LEZ then holds.)
* **No other lock is waited for for good.** The duties are held by the worker
  for a pass, a pass that is a run of bounded reads (it waits for the lock up
  to 60 s); the push job waits for them up to 60 s between two transactions
  and merges at its next step if it did not get them; `challenge`, `respond`
  and `tick` do not wait (`busy: …`). The push status and `push_cancel` take
  nothing but the status's own few-number lock: they answer whatever LEZ does.
* **A push that gets no answer** (a send gives up, LEZ is not reached, the
  duties are busy) is tried again after a pause, from what LEZ then holds: 3
  tries in a row that send no header, 10 s then 20 s apart. `push_status`
  says so (`retry: { attempt, of, error, nextInMs }`, `retries`). When the
  tries are spent it ends as `failed`, `lastError` "gave up after 3 tries in
  a row: …". `push_cancel` ends the pause at once. Any other error (a refused
  transaction, an unstaked account) ends it at once as before.
* **The duties' loop** is a thread that a pass cannot kill: a pass that
  fails logs its errors, one that panics is logged and the next runs, one that
  takes over two minutes is logged. `push_status`'s `dutiesLastPassAt` is its
  heartbeat. Since v0.3.11 it runs a pass every tick (20 s from the start of
  one to the start of the next, and at least a quarter of a tick of rest
  after a long one), not a tick after each pass ended: a pass of 40 s used to
  make a cycle of 60.
* **The watchdog** logs a line when a call is slow, `watchdog: send to
  lez_core has taken 120 s so far (gives up after 420 s)`, repeated each
  minute, and one when a call is given up.

## Used by

Planned, as zXMR moves to this module (its own `evidence`, `checkpoint`,
`relay` and `attestation` calls go; [who may call what](#who-may-call)):

* `zxmr_module` calls `evidence` for every proof it builds (deposits, spends,
  reports), reads `get_config`, `program_check`, `height`, `block`, `attestation`,
  `relayer`, `push_status`, `disputes` and `headers`, and sets the relayer's account with
  `configure`. It reads attestations' roots and records for its own dry runs
  through `lez_core` directly, since they are claims of its transactions.
* The zXMR app (`ui/`) reads `attestation("")` for its Relay tab and the
  Markets screen's header status.
* zXMR's `module/e2e/logosctl.sh` takes the checkpoint that starts the
  attestation from it, relays through it and reads the attestation back. It drives the module from
  a shell, so its test daemons start with `MONERO_ATTESTATION_ALLOW_HOST=1`.

## Not done

* **A run against a sequencer.** The duties are tested in process
  (`tests/duties.rs`, and `attestation_smoke duties` on LEZ's state
  machine with the real guest), not yet through `lez_core` against a
  local sequencer.
* **A private one-step.** The module sends the one-step publicly
  (`OneStep`); proving it privately (`ProveStep`, cheaper at high fees)
  is `attestation_smoke private-step`'s.
* No catalogue has the module yet: CI builds the `.lgx`.

## Build and test

```sh
# The pure core, without the Logos SDK:
nix build github:logos-co/logos-module-builder#rust-sdk-src -o logos-rust-sdk-src
cargo test --manifest-path rust-lib/Cargo.toml --no-default-features
# Against regtest monerod and monero-wallet-rpc (on PATH), with the
# attestation's root and records held in memory in place of LEZ:
cargo test --manifest-path rust-lib/Cargo.toml --no-default-features --test regtest -- --ignored
# The module, and the package logosctl or Basecamp installs:
nix build
nix build .#lgx-portable
```

The crate depends on this repository's `monero-lightclient` and
`monero-attestation-types` by the release tag it is itself tagged with, not
by path: logos-module-builder copies only `rust-lib/` into its build, and a
consumer that pins the crates and this crate at one tag must see one source.
Its `Cargo.lock` locks that tag to the commit that released the crates. The
order of a release is in the top-level README ("Releasing"). CI warns while
`crates/` differs from the locked commit. The regtest test's node helper
(`rust-lib/tests/node/`) is a copy of zXMR's.

`flake.nix` adds `tor_module` to this module's dependencies for bundling
(`configFor`): `monero_node_module` needs it but publishes no config, so
without it a bundle of this module, or of `zxmr_module` and the app above it,
leaves Tor out.
