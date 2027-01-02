# logos-monero-attestation

A Monero light client on LEZ: the state attestation program, which follows
Monero's headers and lets other programs check that a transaction, a payment
or a key image is on Monero's chain, and the Logos core module that relays
headers to it.

It comes from [zXMR](https://github.com/marclawclaw/zxmr), a bonded-vault
Monero bridge, which reads Monero through it. It is useful without zXMR too:
for example, a LEZ token sale that takes XMR directly
([zXMR's docs/xmr-sale.md](https://github.com/marclawclaw/zxmr/blob/master/docs/xmr-sale.md)).

**How it verifies Monero.** Every header's links, timestamps, difficulty and
transaction root are checked on LEZ as it arrives. Its proof of work is
verified **optimistically**, the way an optimistic rollup verifies its
state: relayers claim headers on a stake, a header becomes final once its
challenge window passes undisputed, and a dispute narrows the header's
RandomX computation down to one step that the program checks on LEZ, the
loser forfeiting its stake or bond. It holds as long as one honest watcher,
funded for a bond, gets its moves into LEZ within each response window.
This is how it works today (v0.3.0): see
[How headers are verified](#how-headers-are-verified-optimistically-with-fraud-proofs).
Two potential alternatives, a Monero header zone and validity proofs of
headers, are described [at the end](#potential-alternatives).

## Status

v0.3.17 (2027-01-02): pushing goes on after the module is killed while a batch lands. LEZ had the
batch's claims and `duties.json` did not, so the module claimed the same headers again, and each
push failed with `ClaimExists`. It now looks on LEZ for the account's own claims and goes on from
them; it defends and finalizes them too. Module only: no redeploy.
v0.3.16 (2027-01-01): an app can hold the header transactions back while its person needs the LEZ
wallet. `lez_core` serves one call at a time, and a batch of 8 headers keeps it for some 22 s on a
4-core machine, so during a catch-up nothing else got an answer in time. `step_aside(ms)` holds
claims and finalizing back from the next transaction, for at most 30 s a call. Module only: the
guest and the crates are unchanged, no redeploy.
v0.3.12 (2026-12-20): the module asks who is calling. Logos lets any installed module call any
other, so until now any module on a machine could reconfigure this one, push headers, stake,
withdraw, challenge, respond to disputes or switch the relayer's automation: calls that spend LEZ
gas and put a bond at risk from the account it holds. One table now lists every method
(`module/rust-lib/src/gate.rs`, no wildcard): reads are open; what signs, spends, configures or
starts what the module does on its own is for the modules that call it, by exact name
(`zxmr_module`, `zxmr_ui_backend`), and for the host (a shell: `logoscore`, `logosctl`) only when
the node was started with `MONERO_ATTESTATION_ALLOW_HOST=1`. A method nothing calls today
(`relay`, `submit_header`, `set_acts_for`, `set_auto_relay`, `tick`) is for that host only. Module
only: the guest and the crates are v0.3.5's and v0.3.4's: no redeploy, and the on-chain program and
its image id are unchanged. See [Moving from v0.3.11 to v0.3.12](#moving-from-v0311-to-v0312) and
[the module's README](module/README.md#who-may-call).
v0.3.11 (2026-12-19): `autoRelay` catches up at the pace of a push. On a fresh
devnet it claimed one batch of 8 headers a pass and a pass took 50 to 60 s (a
pass, then 20 s of rest, and the pass's own reads queued in `lez_core` behind
its transaction): 317 headers behind took about 40 minutes, while Monero adds
one a minute, and the app said nothing. When `autoRelay` is on and the
attestation lacks more than a batch, the duties now start the push job
themselves and send batch after batch until it is level (`push_status`'s
`auto` is true, with `sent`, `total`, `recentRate`, `etaMs` as for a push by
hand); switching `autoRelay` off stops it after the transaction in flight, a
failure waits 20 s doubling to 5 min and never spins, and the finalizing and
the defence of the stake go on meanwhile. `push_status` has `autoRelay`: the
state (`off`, `starting`, `level`, `relaying`, `catching_up`, `waiting`,
`retrying`) and, when it waits, why (not staked, wallet closed, attestation
not readable, node unreachable, program refused, ...), from memory. The loop
runs a pass every 20 s, not 20 s after a pass ended; a batch's RandomX
hashes run on all the cores and a batch reads each cache claim once. Module
only: the guest and the crates are v0.3.5's and v0.3.4's: no redeploy. See
[the module's README](module/README.md).
v0.3.10 (2026-12-16): the duties' pass no longer slows a push, and the
push's time left follows its pace now. A pass read every claim of the account
at every pass, so that it grew with the headers pushed and its reads, queued
in `lez_core` between the push's transactions, slowed the push (603 headers
ran at 16 a minute, and slower). It now reads only the claims that can still
change (not those past their windows, or final), at most 64 a pass, 4 while
a push runs, and the watch skips the account's own claims and goes round the
heights. `push_status` has `recentRate` (headers a second over the last 60
s), and `etaMs` is the time left at that rate, not at the average since the
start, which grew as the push slowed. `autoRelay` can be switched on while a
push runs and takes over from the tip when it ends. The guest and the crates
are v0.3.5's and v0.3.4's: no redeploy. See [the module's
README](module/README.md).
v0.3.9 (2026-12-15): no call to another module waits for good. Every call
the module makes to `lez_core` and `monero_node_module` is bounded: it ends in
an error ("lez_core: no answer within 30 s") at its limit, whatever the
transport does (a reply lost on the way, a replica that never arrives), and
no lock or lane is held past it. A push that gets no answer from LEZ is tried
again after a pause (3 tries in a row, 10 s and 20 s apart), says so in
`push_status` (`retry`), and ends as `failed` with `lastError` when the tries
are spent, instead of waiting; the duties' loop survives a pass that fails or
panics. A send that takes minutes is logged by a watchdog. The guest and the
crates are v0.3.5's and v0.3.4's: no redeploy. See
[the module's README](module/README.md#calls-to-other-modules-are-bounded).
v0.3.8 (2026-12-14): a call never holds up the module's other calls.
`push_headers` of 1,836 headers (a transaction each, about one a second)
kept the module busy for half an hour: every other call, `headers` among
them, timed out after 30 s while it ran. The module ran as a Logos
`concurrency: "single"` module, the default, whose calls all run on one
event loop, one at a time. It is now `"multi"`: each call has a thread of
its own, and what the calls share is held only for a read or a write of
memory, never across a call to monerod or to LEZ. And a call that takes
long is a job: `push_headers(to_height)` starts the push on its own thread
and answers at once; `push_status()` reads its progress (`total`, `sent`,
`rate`, `lastError`, …); `push_cancel()` stops it after the transaction in
flight. One push runs at a time. The guest and the crates are v0.3.5's and
v0.3.4's: no redeploy. See [the module's README](module/README.md#concurrency-and-long-calls).
v0.3.7 (2026-12-13): the module sends no transaction for a dispute unless
the user agrees. Until now its duties defended the account's claims and
played the disputes it had started, every 20 seconds, with no setting.
Now that is `autoDefend`, off by default (`set_auto_defend(enabled)`, or
`configure`): with it off the duties only read the disputes, and `awaiting()`
lists what each awaits (the move, its deadline, the account that would
sign) for a person to answer with `respond(program, claim, challenger)`, one
transaction. With it on, the duties answer as before. `autoRelay` no longer
defends. The guest and the crates are v0.3.5's and v0.3.4's: no redeploy.
v0.3.6 (2026-12-12): the module no longer locks up when a call comes in
while its duties are sending. The duties' worker holds them for a whole
pass, and a pass waits on `lez_core`, whose answers reach the module
through its main thread; a call on that thread that waited for the duties
(`dispute_status`, `disputes`, `challenge`, `push_headers`, `tick`) waited
for good, and so did every call after it. A challenger's module froze
this way as its `Timeout` won. Now `dispute_status` and `disputes` answer
from the state the duties were last left in, and `challenge`,
`push_headers` and `tick` answer `busy: …` at once, to be tried again in a
few seconds. The program check no longer holds its lock while LEZ
answers. Module only: the guest is v0.3.5's.
v0.3.5 (2026-12-12): the guest accepts `Initialize` sent to the signer's own
actor, which hands it to the root naming the root's seed, and the module has
`initialize(checkpoint, pow)`. The root is a PDA with no account yet, and
`lez_core`'s generic send cannot attach the evidence that admits it, so
`Initialize` could only be sent by a program's own tooling (the LEZ wallet
CLI's `program` crate, the smoke tests); now an app can, through the module.
The old form (to the root, with that evidence) still works. The guest
changes: **a new image id, a redeploy** (`6685b44033b6ed49b1ed0431765edd3efcad1d03c13f26041f91ce703a5aaf6f`).
v0.3.4 (2026-12-12): the module reads what an attestation holds at each
height, `headers(program, from, to)`: the main chain's block there if
final, and the pending header claims there with their relayer and
challenge window, for an app that shows Monero's chain beside the attested
one (zXMR's Relay page); and pushes the headers it lacks up to a height
then stops, `push_headers(to_height)`: a relayer's "push missing headers"
by hand, beside `autoRelay`. Module only: the crates and the guest are
v0.3.1's.
v0.3.3 (2026-12-12): the module pays the fees of the messages no account
signs. `FinalizeAll`, `Finalize`, `Timeout`, `Withdraw`, `CloseDispute`
and `DropClaim` carry no signer, and v0.3.2 left `lez_core` to pick the
fee payer among the signers, so on a sequencer every one of them was
refused ("no signing account to pay its fees"): a relayer's claims were
never finalized and a challenger could not take a timeout. Now the
configured account pays every transaction's fees (`lez_core`'s
`payer_account_id_hex`; it co-signs outside the account list). Found on
zXMR's local devnet, the first run of `autoRelay` and a dispute on a
sequencer. Module only: the crates and the guest are v0.3.1's.
v0.3.2 (2026-12-12): a fix to the module's program check. lez_core answers
nothing for an account while no LEZ wallet is open, and v0.3.1 took that as
`not_a_program` and kept it, so a check made before the wallet was unlocked
refused every send until the config changed. Now it is `unreadable` and
checked again on the next call. Module only: the crates and the guest are
v0.3.1's. See [Moving from v0.3.1 to v0.3.2](#moving-from-v031-to-v032).
v0.3.1 (2026-12-12): the module checks the attestation program it sends
to. At startup (and `configure`) `monero_attestation_module` reads the
program's header from LEZ's program loader and sends nothing to it unless
its image id is the reviewed build's and it is immutable
([How to verify the attestation program on LEZ](#how-to-verify-the-attestation-program-on-lez)).
The guest builds reproducibly in risc0's Docker image (CI's
`guest-docker`); `monero_attestation_types::loader` decodes a program
header for any client. The guest is v0.3.0's: no redeploy. See
[Moving from v0.3.0 to v0.3.1](#moving-from-v030-to-v031).
v0.3.0 (2026-12-12): the watcher, which completes the optimistic
verification's off-chain half. `monero_attestation_module` relays to a
`FraudProof` attestation (stake,
`ClaimHeaders` in batches, `FinalizeAll`) and defends its claims on its
own; it checks every pending claim against RandomX and the node, and
announces false ones (`suspicious_headers`, `fraud_detected`); a
**person** challenges one (`challenge`), and the module then plays every
round of the dispute to the end (`dispute_status`, `dispute_changed`),
across restarts. Missing a round's deadline forfeits the challenger's
bond: starting a challenge is agreeing to the dispute. The program indexes
pending claims by height and each claim's challengers (two record kinds),
and admits its burn sink itself (`AdmitBurnSink`). Measured in process with
two module instances, a forger and real RandomX (`attestation_smoke
duties`): every dispute message is under 2.2M cycles and 23 KB
([docs/fraud-proofs.md](docs/fraud-proofs.md#disputes-measured-in-process)).
The indexes add about 7% to relaying. See
[Moving from v0.2 to v0.3](#moving-from-v02-to-v03).
v0.2.0 (2026-12-12): cheaper relaying and reads that survive new headers.
Headers can be claimed and finalized in batches (`ClaimHeaders`,
`FinalizeAll`); a pending block's difficulty window is stored as a delta;
a header costs 13.8M at the floor alone and 5.5M in a batch of 8, down
from 18.3M ([Relaying costs](#relaying-costs)). Each relayer's stake
record counts the header claims it made and those that finalized, and
names the account it relays for (`SetActsFor`); finalizing emits a
`HeaderFinalized` event. `ExpectAtLeast` checks a read that stays true as
headers land, for private transactions. The module reads a relayer's
standing and sets its account. The record layout and the messages
changed: see [Moving from v0.1 to v0.2](#moving-from-v01-to-v02).
v0.1.1 (2026-12-12): the module's crate names the crates by its own release
tag, so a consumer can depend on both at one tag ([Releasing](#releasing)).
v0.1.0 (2026-12-12): zXMR's attestation code, moved here. The crates, the
guest, the smoke runner and the module build and pass CI here; the smoke
runs need a sequencer and have not been run from this repository.

**Where the design stands.** Both halves of the optimistic verification
are built. The on-chain half (claims, bisection disputes, the one-step
RandomX check, slashing) has run on a sequencer. The off-chain half, in
`monero_attestation_module` since v0.3.0, relays headers on a stake,
defends its claims, checks every pending claim and flags a forged one,
and plays a dispute to the end once a person has started it; it is tested
in process on LEZ's state machine with the real program, and runs against
a sequencer next. No `FraudProof` attestation is deployed yet: devnets and
zXMR's demo use `Unchecked` (a devnet mode that skips the RandomX check) and hold
nothing of value.

### Next steps

1. ~~zXMR's migration to this repository ([the checklist](#zxmr-migration-checklist-done))~~: done,
   zXMR depends on v0.1.0 (zxmr 7a62341..7e20fe7).
2. ~~The relaying improvements and `ExpectAtLeast`~~: v0.2.0. zXMR's half
   of the relayer links and its move to `ExpectAtLeast` or two phases are
   zXMR's ([Moving from v0.1 to v0.2](#moving-from-v01-to-v02)).
3. ~~A watcher, and `FraudProof` relaying from the module~~: v0.3.0, with
   zXMR's Relay page showing suspicious headers and disputes (zxmr
   7bbef4f). Next: a run against a local sequencer through `lez_core`.
4. Cheaper finalizing: the main chain's difficulty window (about 12 KB) is
   one record read and rewritten by every finalized header; chunking it
   would save about 0.2M cycles a header.
5. A module catalogue entry, once marclawclaw's catalogue exists.

### What it is

v0.1.0 was zXMR's attestation code moved here unchanged, apart from
crate names and the config hash's domain tag (below); zXMR depends on this
repository since. The attestation verifies Monero's proof of work by
fraud-proof disputes (`PowMode::FraudProof`); a devnet can skip it
(`PowMode::Unchecked`): see
[How headers are verified](#how-headers-are-verified-optimistically-with-fraud-proofs).

## How headers are verified: optimistically, with fraud proofs

This is how the attestation works: the program on LEZ checks everything
about a header except its proof of work, and the proof of work is verified
optimistically, the way an optimistic rollup verifies its state. The full
design, its attacks and its economics are in
[docs/fraud-proofs.md](docs/fraud-proofs.md).

On every header, as it arrives, the program checks:

* the links between blocks;
* median timestamps;
* the difficulty rule and cumulative work;
* transaction roots.

The header's RandomX hash is claimed by a relayer on a stake. The claim
stays pending through a challenge window and becomes final if nobody
disputes it. Anyone who recomputes the hash and finds it wrong challenges
it on a bond; the dispute narrows the computation down to one RandomX step,
which the program checks itself, and the loser forfeits its stake or bond.
Neither side runs RandomX on LEZ: they run it off-chain, as any Monero node
does.

A devnet can run the program `Unchecked` (a devnet mode that skips the
proof of work); a consumer reads `pow` from the config and treats an
`Unchecked` attestation as a devnet's.

### Why optimistically

RandomX is verified directly with the reference library (the light
client's `randomx` feature, tested on mainnet blocks), but that check
cannot run where it would be needed:

* **Not in a LEZ program.** A light-mode RandomX check needs a 256 MiB
  cache built from a seed that changes every 2048 blocks. Then it runs
  about 16,000 cache-derived reads and about 4 million instructions of a
  random program, with floating point that the zkVM can only emulate.
  That comes to roughly a billion cycles or more per header (an
  estimate), 100 to 1,000 times the 10M cap. No program can hold the
  cache between messages.
* **Not in LEZ itself.** LEZ sequencers will not verify Monero headers.

Checking only the one step two parties disagree on fits easily: every
dispute message measured is under 2.2M cycles and 23 KB
([docs/fraud-proofs.md](docs/fraud-proofs.md#disputes-measured-in-process)).

### Claims, the challenge window and disputes

```mermaid
stateDiagram-v2
    [*] --> Pending: ClaimHeaders (on a stake, all checks but PoW)
    Pending --> Final: challenge window passes undisputed
    Pending --> Disputed: Challenge (bond)
    Disputed --> Pending: claimant wins, takes the challenger's bond; window resumes
    Disputed --> Rejected: challenger wins, takes part of the claimant's stake
    Rejected --> [*]: header and its descendants dropped
    Final --> [*]: usable as evidence by consumers
```

**The step machine.** RandomX in light mode is written as a
deterministic step machine with software floats, in two parts. The cache
part builds the 256 MiB cache from the seed. It runs once per seed epoch
and is claimed and disputed on its own. The hash part hashes the header
from that cache. One step is one bounded piece of work: an Argon2d block,
a program generation, or one VM instruction. A state is a root over the
small state (registers, counters, the current program) and Merkle trees of
the cache and the scratchpad. The attestation can compute the starting
state itself from the cache claim and the header. A submitter claims the
RandomX hash and the number of steps, and the attestation checks at
submission that the hash meets the header's difficulty. A dispute is over
whether running the machine from the start really ends there.

**The dispute.** A hash takes about 4.2 million steps and a cache about
790,000. Each move of the claimant posts the state roots that split the
disputed range into `k` parts (the split, a config value), and the
challenger names the first part it disagrees with: 6 rounds over a hash
at a split of 16, 22 at a split of 2. Each move has a response deadline,
and whoever misses one loses.

```mermaid
sequenceDiagram
    autonumber
    participant S as Relayer (claimant)
    participant A as Attestation program (LEZ)
    participant C as Watcher (challenger)
    participant B as Consumer (e.g. zXMR)
    S->>A: ClaimHeaders(header, final state root), on its stake
    Note over A: Checks links, difficulty, tx root and that<br/>the claimed hash meets the difficulty.<br/>Header pending.
    C->>C: Recompute RandomX off-chain: hash differs
    C->>A: Challenge(header, bond)
    Note over A: Header disputed. Agreed: start state (step 0).<br/>Disputed: claimed final state (step N).
    loop 6 rounds at a split of 16, each with a deadline
        S->>A: State roots splitting the disputed range
        C->>A: The first part it disagrees with
        Note over A: Keeps that part
    end
    Note over A: Narrowed to step i: both agree on state i,<br/>disagree on state i+1
    S->>A: State i's touched registers and memory, with Merkle proofs
    Note over A: Runs one step from state i and<br/>compares with the claimant's state i+1
    alt claimant's state i+1 is wrong
        A->>C: Its bond back and part of the stake
        Note over A: Header and its descendants rejected
    else claimant's state i+1 is right
        A->>S: Challenger's bond
        Note over A: Header back to pending, its window resumed
    end
    B->>A: Expect: reads only final headers
```

### What a consumer sees

A consumer does not change for it. It names the attestation like any other
(a zXMR curator, when opening a market), and the attestation shows it only
final headers: its tip is the heaviest chain of final headers. A dispute
holds the tip back, and a tip that lags shows in the stall history the
attestation keeps, which a consumer's deadlines read (zXMR pauses them).
A fake branch falls with its first header: one successful challenge
rejects every header built on it.

### What it relies on

The trust model is the design. A forged header is rejected, and its
relayer's stake slashed, as long as:

* **one honest watcher is online** while the header is pending, able to
  recompute RandomX (any Monero node can);
* **that watcher is funded** for a challenger's bond;
* **LEZ does not censor the watcher's messages for a whole response
  window**, so each of its moves lands before its deadline.

Nobody else is trusted, and anyone can relay or challenge. Every party
whose funds rest on the attestation can be that watcher by running
`monero_attestation_module` with `autoWatch`: it checks every pending claim
against RandomX and its node and flags a forged one (`suspicious_headers`,
`fraud_detected`). It never challenges on its own: a **person** starts a
challenge (`challenge`, from an app such as zXMR's Relay page), and the
module then plays every round of the dispute to the end, across restarts.
A round's deadline that passes while the module is stopped forfeits the
challenger's bond: starting a challenge is agreeing to keep the module
running until it ends ([The module's calls](#the-modules-calls),
[docs/fraud-proofs.md](docs/fraud-proofs.md#watching-and-disputes-in-the-module)).

### Costs

* **Relaying.** About 13.8M per header at the floor fee (claim 6.5M,
  finalize 7.3M), 5.5M in batches of 8 ([Relaying costs](#relaying-costs)).
  Most of it moves the difficulty window, about 12 KB a header, so that
  difficulty and every claim's target are checked without trusting anyone;
  so every header is relayed, whether a consumer needs it or not.
* **Latency.** A read waits for the challenge window of the last header it
  needs: with a window of a few hours, a deposit waits that much past its
  confirmations.
* **Griefing.** A challenger that disputes an honest header loses its bond,
  and while the dispute runs the header is held back: at a split of 16,
  up to 6 rounds of two response windows, about 12 hours with hour-long
  windows.
  Shorter windows cut that, if a censored watcher can still land a move in
  one.
* **Spam.** Every forged header costs its relayer a stake; a watcher holds
  enough to challenge each forgery pending at once when bonds are sized
  against both ([the sizing](docs/fraud-proofs.md#economics)).
* **Cache sharing.** The cache depends only on the seed, which changes
  every 2048 blocks. Its root is claimed once per seed and disputed
  separately, and each header's computation starts from it; a header
  becomes final once its seed's cache claim is final.

### What it is built from

* RandomX written as a step machine (`monero-randomx`, feature
  `fraud-proof`), with floating-point results identical to Monero's;
* Merkle commitments over its state, and the one-step check in the
  attestation guest;
* the dispute state machine and the relayers' stakes in the program;
* the relayer and the watcher in `monero_attestation_module`.

It is the same kind of machine as Optimism's and Arbitrum's fault proofs,
applied to one function.

### Possible optimisations

A dispute is already paid by its loser: the relayer's stake repays a
winning challenger's fees, and the challenger's bond repays a wrongly
challenged relayer (see [the sizing](docs/fraud-proofs.md)). So a rational
relayer never forges, and in equilibrium disputes do not happen. What
costs in practice is the capital locked in stakes and bonds, the delay a
dispute adds, and keeping someone watching. These would cut those costs.
None is built or measured yet.

* **A larger split.** At a split of 16 a dispute over one hash (4.24M
  steps) takes 6 rounds. At 256 it takes 3, with 255 roots (about 8 KB)
  per move, well under a transaction's storage limit (1M bytes on the
  public LEZ testnet). Half the rounds halves a dispute's delay, and so a
  griefer's hold on an honest header. It also shortens the stretch over
  which fees can spike, which may allow smaller stakes and bonds. Measure
  64 and 256 before changing the default.
* **The one-step proved privately on both sides.** A claimant that proves
  the one-step locally defends for about 16M instead of 26M. Bonds can be
  sized on that once the two-phase form stops a griefer from making the
  proof stale ([docs/gas.md](docs/gas.md)).
* **Watchers with a reason to watch.** If nobody ever cheats, watching
  earns nothing, so watchers may drop out, and then cheating pays (the
  verifier's dilemma). Here the parties whose funds rest on the
  attestation already run its module: a consumer's users, operators and
  curators. The module detects a forged header for each of them, and any
  of them can challenge from the app, so no paid watcher is needed. The
  challenger's share of the slashed stake is the reward on top. Challenges
  are started by a person, never automatically.
* **A one-round dispute.** If a claimant committed to its whole trace and
  published the intermediate roots on request (about 136 MB a header, for
  example on Logos Storage), a challenger could find the first wrong step
  locally and name it in one move, with bisection as the fallback when
  the roots are withheld. It saves rounds at the cost of storage and
  complexity.
* **A hybrid with validity proofs.** A claimant answers a challenge with
  one validity proof of the hash in place of the rounds
  ([validity proofs of headers](#validity-proofs-of-headers-zk)).

## What's here

| Path | What |
|---|---|
| [`crates/monero-evidence`](crates/monero-evidence) | Monero evidence checks: transactions (pruned, with the prunable hash), inclusion proofs (Merkle branch and header), payment proofs (`OutProofV2`/`InProofV2`-like, bound to a message), key image proofs (`export_key_images` format), message signatures, addresses. `no_std`. |
| [`crates/monero-lightclient`](crates/monero-lightclient) | The header-chain light client (linkage, median timestamps, difficulty, fork bound, pruning), the state attestation it runs as (config, stall history), optimistic headers settled by bisection disputes (`fraud`), and the partial record store (`store`). Re-exports `monero-evidence`. `no_std`; `randomx` adds a host-only RandomX verifier, `sim` synthetic chains and transactions. |
| [`crates/monero-randomx`](crates/monero-randomx) | RandomX light mode as a deterministic step machine in `no_std` Rust with software floats, with state commitments and one-step witnesses; `fraud-proof` makes it the light client's `StepMachine`. |
| [`crates/monero-attestation-types`](crates/monero-attestation-types) | The attestation program's messages (`AttestationMessage`), account layout, claims and dry runs, without LEZ; `devnet` adds a synthetic chain. |
| [`program/methods/guest`](program/methods/guest) | The attestation's LEZ v0.4.1 guest (`attestation.bin`), its own workspace with risc0's accelerated `sha2`, `curve25519-dalek` and `crypto-bigint` patched in, and `monero-ed25519` vendored to build with them. |
| [`program/smoke`](program/smoke) | Deploys the guest to a sequencer and drives it: `Unchecked` headers and a read, or `FraudProof` stakes, claims and real RandomX disputes, or a private one-step. |
| [`program/attestation-idl.json`](program/attestation-idl.json) | SPEL IDL of `AttestationMessage`, kept by hand (SPEL is not installed here). |
| [`module/`](module) | `monero_attestation_module`, the Logos core module: relays headers, reads attestations, builds inclusion evidence. See [module/README.md](module/README.md). |
| [`docs/fraud-proofs.md`](docs/fraud-proofs.md) | The fraud-proof design, its attacks, stages and measured costs. |

## Build and test

```sh
cargo test --workspace --features monero-lightclient/randomx   # all tests, RandomX PoW on mainnet blocks
cargo test --release -p monero-randomx -- --ignored             # the slow step-machine tests
cargo build -p monero-lightclient -p monero-attestation-types --no-default-features \
    --target riscv32imac-unknown-none-elf                       # no_std, as the guest builds them
tools/fetch_fixtures.py 3800000 > crates/monero-lightclient/tests/fixtures/mainnet-3800000.json
```

The guest builds locally with risc0's toolchain (`rzup`; no Docker), in the
`program/` workspace, which pins LEZ v0.4.1:

```sh
cd program
make guest                            # target/riscv-guest/.../attestation.bin, and target/release/image_id
make smoke PAYER=<funded account>     # LEE_WALLET_HOME_DIR=<wallet>, against its sequencer
make fraud PAYER=<funded account>
cargo run --release -p monero-attestation-smoke -- local \
    target/riscv-guest/monero-attestation-methods/monero-attestation-guest/riscv32im-risc0-zkvm-elf/release/attestation.bin
cargo run --release -p monero-attestation-smoke -- duties \
    target/riscv-guest/monero-attestation-methods/monero-attestation-guest/riscv32im-risc0-zkvm-elf/release/attestation.bin
```

`attestation_smoke local` needs no sequencer: it runs each message on LEZ
v0.4.1's state machine in process (`r0vm` on PATH), as the sequencer would,
and prints its cycles, transaction bytes and fee at the floor.
`attestation_smoke duties` runs `monero_attestation_module`'s fraud-proof
duties the same way: two module instances relay, watch and play disputes
against a forger, with real RandomX. On v0.1.1's
guest it reproduces the sequencer's measurements exactly. CI runs it and
puts the table in the job summary.

A local build's image id depends on the machine and the checkout's path
(CI's `program` job prints its own: `3c7d951f…` at v0.3.0 and v0.3.1). At
v0.3.0 and v0.3.1 this machine's build is
`c70315d89a90f5f1d5d5c6d8db06a08c6c5d32be04fda580ba0d9d4377802a21` (v0.2.0's
was `12809503…`, v0.1.0's `489d20cd…`). The reproducible build, in risc0's
Docker image (`RISC0_USE_DOCKER=1`, CI's `guest-docker`), is the one to
deploy and check against: v0.3.5's is
`6685b44033b6ed49b1ed0431765edd3efcad1d03c13f26041f91ce703a5aaf6f`; v0.3.1's (and v0.3.2's to v0.3.4's, the same guest) was
`b5a028dbcd06a5feca682b22816842570761a1967602e724773ca927b84f0522`.

The module (see [module/README.md](module/README.md)):

```sh
cd module
nix build github:logos-co/logos-module-builder#rust-sdk-src -o logos-rust-sdk-src
cargo test --manifest-path rust-lib/Cargo.toml --no-default-features
cargo test --manifest-path rust-lib/Cargo.toml --no-default-features --test regtest -- --ignored  # monerod on PATH
nix build .#lgx-portable --accept-flake-config
```

CI runs all of it except the smoke runs against a sequencer.

## Releasing

Consumers depend on the crates and on the module's crate
(`monero_attestation_module`) at **one tag**, for example:

```toml
monero-lightclient = { git = "https://github.com/marclawclaw/logos-monero-attestation", tag = "v0.3.4" }
monero-attestation-types = { git = "https://github.com/marclawclaw/logos-monero-attestation", tag = "v0.3.4" }
monero_attestation_module = { git = "https://github.com/marclawclaw/logos-monero-attestation", tag = "v0.3.4", default-features = false }
```

Cargo treats each git reference as its own source, so the module's crate
must name the crates by that same tag: otherwise a consumer gets two copies
of `monero-attestation-types`, and `cargo vendor` refuses. The module cannot
depend on them by path, because logos-module-builder copies only
`module/rust-lib/` into its build. So a release goes in this order:

1. **Crates.** Commit and push the changes to `crates/` (and the guest), and
   let CI pass. Call that commit `C`.
2. **The module's pin.** In a following commit, point
   `module/rust-lib/Cargo.toml` at the coming tag (`tag = "vX.Y.Z"`) and its
   `Cargo.lock` at `C`: the lock's source lines read
   `git+https://github.com/marclawclaw/logos-monero-attestation?tag=vX.Y.Z#C`.
   Cargo fetches the locked commit, so this builds and passes CI before the
   tag exists. CI checks that `crates/` has not changed since `C`.
3. **The tag.** Tag that second commit `vX.Y.Z` once CI is green, and push the
   tag. At the tag, the module names the crates by the tag itself, so a
   consumer pinning `vX.Y.Z` for both gets one source.

To write the lock in step 2, pin `rev = "C"` first, run `cargo update -p
monero-lightclient -p monero-attestation-types`, then replace `?rev=C#C`
with `?tag=vX.Y.Z#C` in the lock and `rev` with `tag` in the manifest.
`program/`'s smoke runner depends on the module by path (its crates
patched to `crates/`): while the manifest still says `rev`, run `cargo
metadata --manifest-path program/Cargo.toml` too, so that its lock is
current and `--locked` needs no tag.

## The module's calls

`monero_attestation_module` depends on `monero_node_module` and `lez_core`,
and bundles `tor_module` (which `monero_node_module` needs but does not
declare). Every call returns `{ "ok": true, "result": … }` or
`{ "ok": false, "error": … }`, hashes and accounts as hex, `u128`s as decimal
strings:

| Call | What |
|---|---|
| `configure({ network, account, attestation, autoRelay, autoDefend, autoWatch, batch, expectedImageId, allowMutable })`, `get_config()` | The node's network, the LEZ account that signs relayed headers, the attestation program to relay to and read; whether to relay, to answer disputes and to watch on its own, and the headers per claim; for a devnet's own build, its image id and whether a mutable program is accepted ([How to verify the attestation program on LEZ](#how-to-verify-the-attestation-program-on-lez)). `configure` returns the program check. |
| `program_check()` | Whether the configured attestation is the reviewed build and immutable: `ok`, `code`, `reason`, `imageId`, `expected`, `expectedFrom`, `immutable`, `allowMutable`. Until it is `ok` the module sends nothing to it. |
| `height()`, `block(height)` | From the node: its height; a block's hash, header, transaction root and hashes. |
| `evidence(txid)` | A transaction's pruned form, its inclusion proof, height and node confirmations, all of it as borsh hex, and where the configured attestation places it (`attested`). |
| `checkpoint(top, max_fork_depth)` | The 735-block checkpoint an attestation's `Initialize` carries, as borsh hex. |
| `attestation(program)` | An attestation's root: tip and fork bound, published config, stall history, and its config hash; for the configured one, `programCheck`. |
| `place(program, txid)` | Where an attestation places a transaction, as a program reading it would see it. |
| `push_headers(to_height)` | Start pushing the headers the attestation lacks up to `to_height` (capped at the node's tip): `ClaimHeaders` in the config's batches on a `FraudProof` attestation (staked first; the duties finalize them), `Submit` on an `Unchecked` one. **A job**: it runs on its own thread and the call answers at once with `{ job, total, status }`. Refused while `autoRelay` is on; while a push runs, `{ ok: false, error: "a push is running", status }`. |
| `push_status()` | The push job's progress, from memory: `{ job, state (idle, planning, running, done, failed, cancelled), running, cancelling, total, sent, remaining, transactions, failed, lastError, startedAt, finishedAt, elapsedMs, rate, recentRate, etaMs, heightsDone: { from, to }, dutiesRunning, auto, autoRelay }`. `auto`: the push is `autoRelay`'s own catch-up. `autoRelay`: `{ enabled, state (off, starting, level, relaying, catching_up, waiting, retrying), why (when waiting: no_account, no_attestation, wallet_closed, attestation_unreadable, program_refused, not_staked, stake_not_active, node_unreachable, manual_push), reason, error, behind, failures, nextInMs, held, at, finalize }`; `finalize` is null while the claims whose windows ran are being finalized, else `{ error, failures, since, waiting, batch }` ([the module's README](module/README.md#contract)). `rate` is headers a second since the start; `recentRate` over the last 60 s (null until 3 transactions and 10 s); `etaMs` the time left at the recent rate (null until there is one, and when no push runs). Answers while the push sends. |
| `push_cancel()` | Stop the running push after the transaction in flight: `{ cancelled, status }`. What was sent stays sent. |
| `step_aside(ms)` | Hold back the header transactions (claims, submits, finalizing) for `ms`, at most 30 s, so that an app's person gets their turn on the LEZ wallet; `0` ends it. The transaction in flight finishes. Call it again to hold on. Returns `{ asideMs }`. Dispute answers are not held back. |
| `relay(max_blocks)`, `submit_header(height)` | Submit the headers the attestation lacks (`Unchecked` mode), one transaction each; `relay` answers when the last is in its block (for more than a few, use `push_headers`). Refused while a push runs. |
| `relayer(program, relayer)` | A relayer's standing (`FraudProof` mode), from its stake record: `staked`, `amount`, `status`, `pending`, `claimed` and `finalized` header claims, `actsFor`. Empty arguments mean the configured attestation and account. |
| `set_acts_for(acts_for)` | Name the account the configured account relays for (hex, or empty for none), in its stake record on the configured attestation. |
| `stake()`, `unstake()`, `withdraw()` | The configured account's stake on the configured `FraudProof` attestation. |
| `headers(program, from, to)` | What an attestation holds at each height from `from` to `to` (at most 32): `block` (its main-chain block's hash and timestamp, if final) and `claims` (the pending header claims there: `claim`, `hash`, `timestamp`, `relayer`, `ours`, `claimedAt`, `windowEndsAt`, `disputes`). A final block's claim record goes when it is finalized, so who relayed it is not kept. |
| `suspicious_headers(program)` | The pending claims the module finds false: `claimHash`, `height`, `relayer`, `reason` (`invalid_pow`, `invalid_cache`, `forged_cache`, `not_on_main_chain`), `challengeable`, `windowEndsAt`, `challengeBond`, `challengers`. |
| `set_auto_defend(enabled)`, `set_auto_relay(enabled)` | Switch `autoDefend` or `autoRelay` alone and save it. `autoRelay` may be switched while a push runs: it takes over from the tip when the push ends. |
| `challenge(program, claim)` | A person's call: post the bond and start a dispute, which the module then plays to the end if `autoDefend` is on (else a person answers each move). Refused unless the module finds the claim false. |
| `dispute_status(program, claim)`, `disputes()` | The configured account's disputes: role, outcome, rounds, range, whose turn, deadline, bond, `move` (the move it awaits from the account, if any). |
| `awaiting()` | The open disputes that await a move from the account: the dispute, `move`, `deadline`, `now`, `timeLeft`, `account`. |
| `respond(program, claim, challenger)` | A person's call: make the next move in a dispute as the configured account, one transaction. `{ move, dispute }`. |
| `tick()` | Run the duties now (a worker runs them every 20 s). Events: `fraud_detected`, `dispute_changed`. |

## How to verify the attestation program on LEZ

**What the image id is.** A LEZ thing, not a Monero one: the hash of the
attestation program's compiled RISC Zero code, as deployed on LEZ. LEZ's
program loader computes it from the bytecode at deploy time; a deployer
cannot choose it. The reproducible build of this repository at a release
tag gives it: the guest built in risc0's pinned Docker image
(`RISC0_USE_DOCKER=1 cargo build --release -p monero-attestation-methods`
in `program/`, then `target/release/image_id`), which CI's `guest-docker`
job runs and prints. v0.3.5's is
`6685b44033b6ed49b1ed0431765edd3efcad1d03c13f26041f91ce703a5aaf6f` (v0.3.1's to v0.3.4's was
`b5a028dbcd06a5feca682b22816842570761a1967602e724773ca927b84f0522`). (A build with
the local risc0 toolchain gives an id that depends on the machine and the
checkout's path: fine for a devnet, not for checking a deployment.)

**Who checks it, and when.** Anyone pointing software at a deployed
attestation: `monero_attestation_module` itself, a curator opening a zXMR
market on it, a user's client. Two things:

* **the right program:** the header's `image_id` equals the reviewed
  build's;
* **immutable:** the header's `immutable` flag is true. Immutability is
  permanent, so the check stays valid once made.

**How.** Read the program's account through the node's account read
(`lez_core`'s `get_account_public`), take the actor state of the program
loader (account `0xFE…FE`) and decode it as
`LoaderEntry::Header(ProgramHeader { image_id, program_first_segment,
immutable })`. `monero_attestation_types::loader` (feature `loader`)
decodes and checks it without LEZ's crates; `attestation_smoke duties`
checks that decoding against LEZ's own on a real deployment.

**The module does it at startup.** `monero_attestation_module` checks the
configured attestation once, when it is known (at startup, at `configure`,
and again if `configure` changes it or the expectations), against the
image id it ships with (`program_check::ATTESTATION_IMAGE_ID`, which CI
compares with the reproducible build). Until the check passes it sends
nothing to the attestation, and says why in `program_check()` (and in
`attestation("")`'s `programCheck`): `{ program, ok, code, reason, imageId,
expected, expectedFrom, immutable, allowMutable }`, `code` one of `ok`,
`not_a_program`, `wrong_image_id`, `mutable` or `unreadable` (LEZ not
answering yet, or giving no account at the attestation, which is what
lez_core answers while no LEZ wallet is open: checked again on the next
call, so a check made before the wallet is unlocked passes once it is). A devnet that deploys its
own build says so in the config, and the check reports it:

```json
{ "network": "regtest", "account": "…", "attestation": "…",
  "expectedImageId": "<the devnet build's image id, hex>",
  "allowMutable": false }
```

`allowMutable: true` accepts a mutable program, for a devnet that
redeploys in place; nothing skips the check.

**What zXMR records.** A zXMR market stores the attestation's image id
the curator checked in its `ChainSource`, so a user's client can repeat
the check, and `zxmr_module` compares it with the attestation
`monero_attestation_module` verified.

**Optional on-chain hardening.** LEZ v0.4.1's loader has `AssertMutable`,
a message any program can send to fail unless a header is mutable, but no
counterpart. A message such as `AssertHeader { image_id, immutable }`
would let a consumer program enforce the check itself, in the transaction
that opens a market (loader messages run only in public execution, and
opening a market is public). That is defence in depth, a one-message
addition to LEZ's program loader, not a gap in the design: the check above
is made by every client before it relies on the program.

## Reading the attestation from a program

A program that takes Monero evidence reads the attestation in the same
transaction, from claims, and the attestation checks them:

1. Off-chain, the client dry-runs the program's message on the attestation's
   records, fetched from LEZ as the run asks for them
   (`monero_attestation_types::dry_run`). The records the run read, and the
   root's bytes, are the claims (`AttestationClaims { root, claims }`).
2. The message carries them. The program rebuilds a strict read-only view
   (`AttestationClaims::view()`, an `Attestation` that panics on any record
   not claimed) and runs on it, through `ChainView`: `verify_inclusion(tx,
   proof)` gives the block's hash, height, timestamp and confirmations, or
   `NotInMainChain`/`UnknownBlock`; `block_status`, `network`,
   `max_fork_depth`, `retention` and `pow` say the rest. `config_hash()` and
   `stalls()` give the config the program committed to and the stall
   history its deadlines read.
3. The program sends the attestation's root actor
   (`state_account(attestation program)`) an
   `AttestationMessage::Expect { root, claims }`. The root checks its state
   equals `root` byte for byte, and each claimed record its value; any
   difference fails the whole transaction. Nothing is written.

`Expect` holds only until the root changes, which every new header does: a
public transaction lands well before, a private one (proven over many
minutes) rarely does. A read that stays true as the chain grows, such as
"this block is on the main chain at this height, with at least this many
confirmations", sends `ExpectAtLeast { config, min_tip_height, main,
claims }` instead (`expect_at_least(&claims, main)` builds it from the dry
run's claims): the root checks its config hash, that its tip is at least
`min_tip_height` high, that each `(height, hash)` in `main` is on its main
chain (by the main index's record, which the transaction declares too:
`AttestationMessage::declared_records`) and that each claimed record
holds. A read of the clock, the stall history or the tip's hash cannot use
it; those need `Expect`. `crates/monero-attestation-types/tests/read.rs`
shows an inclusion read failing `Expect` after another header and passing
`ExpectAtLeast`, and failing it once a reorg takes the block off the main
chain.

The program must pick the attestation program itself (zXMR fixes it per
market, with the config hash and network), never take it from the message,
and should check `pow` (an `Unchecked` attestation is a devnet's). The
transaction declares the attestation's root and claimed records as accounts.
zXMR's `program/methods/guest/src/bin/zxmr.rs` (`expect_message`) and its
`zxmr_program_types` show it whole.

## Known limits

From zXMR's measurements ([docs/gas.md](https://github.com/marclawclaw/zxmr/blob/master/docs/gas.md)):

* **`Expect` needs an exact root match, so private reads go stale.** The
  root (`AttestationHead`) holds the tip and the stall history, so it changes
  each time a header joins the main chain: about every two minutes on a live
  chain. A public message lands seconds after its dry run and is fine. A
  privacy-preserving transaction is proven over 15 to 26 minutes, so a
  private message that reads the attestation (zXMR's `ProveDeposit`) nearly
  always fails at settlement, and is charged.
* **Two fixes:**
  1. **`ExpectAtLeast`** (built in v0.2.0, [above](#reading-the-attestation-from-a-program)):
     valid while the live tip is at least `min_tip_height` and each named
     block is still on the main chain at its height. An inclusion read stays
     true as confirmations grow. It cannot serve a read of the clock or the
     stall history, which deadlines use, and it does not help a private
     message whose own program's records change meanwhile.
  2. **Two phases** (zXMR's docs/gas.md recommends it for `ProveDeposit`,
     and it is the consumer's to build): the private transaction checks the
     proof and stores the result as an immutable fact record, touching no
     live state; a public message then uses the fact and reads the
     attestation as now, landing in seconds. It also covers the consumer's
     own records and deadline reads.

## Relaying costs

Measured by `attestation_smoke local` (each message as LEZ v0.4.1's
sequencer charges it; split 16, the FraudProof relayer's day of
`program/smoke/src/local.rs`). Fee units at the floor: 8 × (cycles +
bytes). v0.1.1's figures are the sequencer's, which the harness reproduces.

| Message | Records (v0.2.0) | v0.1.1 cycles / bytes / fee | v0.2.0 cycles / bytes / fee |
|---|---:|---:|---:|
| Header claim, parent final | 9 | 0.98M / 13.8 KB / 7.95M | 0.80M / 13.9 KB / 6.49M |
| Header claim, parent pending | 12 | 1.03M / 14.5 KB / 8.38M (11 records) | 0.92M / 14.7 KB / 7.51M |
| Finalize a header | 8 | 1.27M / 25.4 KB / 10.35M | 0.90M / 13.8 KB / 7.27M |
| `ClaimHeaders`, 4 headers (parent final) | 24 | | 1.67M / 16.0 KB / 13.50M |
| `ClaimHeaders`, 8 headers (parent pending) | 47 | | 3.03M / 19.8 KB / 24.43M |
| `FinalizeAll`, 4 headers | 23 | | 1.48M / 17.2 KB / 11.96M |
| `FinalizeAll`, 8 headers | 43 | | 2.39M / 24.1 KB / 19.28M |
| Cache claim with the programs | 4 | 1.25M / 32.1 KB / 10.29M | 1.26M / 32.1 KB / 10.32M |
| Finalize a cache claim | 2 | 0.09M / 0.9 KB / 0.74M | 0.10M / 0.9 KB / 0.77M |
| Stake | 1 | 0.06M / 1.1 KB / 0.47M | 0.06M / 1.1 KB / 0.48M |
| `SetActsFor` | 1 | | 0.06M / 0.9 KB / 0.47M |
| `Expect` (inclusion read, no records) | 0 | 0.02M / 0.8 KB / 0.14M | 0.02M / 0.8 KB / 0.14M |
| `ExpectAtLeast` (inclusion read, one main-index record) | 1 | | 0.08M / 0.6 KB / 0.62M |
| `Submit` (`Unchecked`) | 4 | 0.79M / 12.7 KB / 6.40M | 0.79M / 12.7 KB / 6.41M |

Per header, claimed and finalized: **18.3M** at v0.1.1 (2.25M cycles);
**13.8M** singly at v0.2.0 (1.69M cycles); **6.4M** in batches of 4 and
**5.5M** in batches of 8 (0.68M cycles). At a header every two minutes that
is 13.2G a day before, 9.9G singly and 3.9G in batches of 8.

Where it came from:

* **Window deltas.** A pending block's window record was its whole
  difficulty window (735 entries, about 12 KB), written by the claim and
  read and moved by finalizing. It is now the blocks pushed since a final
  block's window, or a pending one's kept whole every 17th block
  (`MAX_WINDOW_DELTA` = 16), and finalizing never reads it: a block's
  window is its parent's in the chain plus itself. Finalizing lost a 12 KB
  record (25.4 to 13.8 KB) and 0.37M cycles.
* **Batches.** Each record a transaction touches costs a guest run of its
  own (about 25 to 30k cycles), and a transaction's fixed part (the root,
  the main window) about 0.5M: a batch pays the fixed part once. A batch
  claims each header as `ClaimHeader` would, in turn, so a header may name
  an earlier one of the batch as its parent; a batch of 8 is 3.0M cycles,
  under LEZ's 10M cap. Batching delays a header's claim, and so its
  finality, by up to the batch's span (about 15 minutes for 8).
* **Counts, acts-for and the event** cost no measurable cycles: three
  fields in the stake record the claim already rewrites.

## Moving from v0.3.11 to v0.3.12

* **No redeploy:** the guest is v0.3.5's, the crates are unchanged and the image id is the same.
* **Dependencies:** a Basecamp app pins the module at v0.3.12.
* **Who may call what changed, and this can break a caller.** Reads (`get_config`, `program_check`,
  `height`, `block`, `evidence`, `checkpoint`, `attestation`, `place`, `relayer`, `headers`,
  `suspicious_headers`, `dispute_status`, `disputes`, `awaiting`, `push_status`) answer any caller as
  before. Every other method is refused unless its caller is a module the table names (`zxmr_module`:
  `configure`; `zxmr_ui_backend`: `configure`, `set_auto_defend`, `initialize`, `push_headers`,
  `push_cancel`, `stake`, `unstake`, `withdraw`, `challenge`, `respond`) or the host with the
  variable below. A refusal is the call's error, `monero_attestation_module refused <method>: ...`,
  and a line in the module's log.
* **A server relayer driven from a shell** (`logoscore`, `logosctl`) is the host, which is refused
  by default. Start the node with `MONERO_ATTESTATION_ALLOW_HOST=1` in its environment (`1` only;
  read once, when the module starts; module processes inherit the daemon's environment) and the
  host may call the sending methods as the shell it is. Do not set it for a Basecamp that runs
  other apps: on a host that gives its plugins the host's identity, another app's screen is
  indistinguishable from a shell. An app other than zXMR's that calls this module's sending methods
  needs a line in the table (a release).
* **Upgrade:** install v0.3.12 in place of v0.3.11; the stored config and duties files are
  unchanged. Pin zXMR's `zxmr_module` and `zxmr_ui` at the versions that name v0.3.12 (their
  pins are what call this module under their own names).

## Moving from v0.3.10 to v0.3.11

* **No redeploy:** the guest is v0.3.5's, and the crates are unchanged.
* **Dependencies:** a Basecamp app pins the module at v0.3.11.
* **`push_status` gains fields, none changes:** `auto` (the push is
  `autoRelay`'s own) and `autoRelay` (`{ enabled, state, why, reason, error,
  behind, failures, nextInMs, held, at }`: [the module's
  README](module/README.md#contract)). A view that shows "your node pushes the
  headers itself" should show `autoRelay.state` and `why` instead, and the
  push's progress when `auto` is true.
* **`push_headers` while the catch-up runs** answers `{ ok: false, error:
  "autoRelay is catching up on its own: its push is running …", status }`;
  `push_cancel` stops the catch-up too, and `autoRelay` then claims one batch
  a pass until it is switched off and on.
* **The duties' loop** runs a pass every 20 s from the start of the last,
  not 20 s after it ended.

## Moving from v0.3.9 to v0.3.10

* **No redeploy:** the guest is v0.3.5's, and the crates are unchanged.
* **Dependencies:** a Basecamp app pins the module at v0.3.10.
* **The duties' pass no longer grows with the claims.** It read every claim
  the account had pushed, again at every pass (and the watch read them once
  more, with one read for each height): a push of 603 headers made passes of
  well over a thousand reads, queued in `lez_core` between the push's
  transactions, and the push slowed as it went. A pass now reads the claims
  that can still change, at most 64 (4 while a push runs), and the watch at
  most 32 heights (4 while a push runs), going round. See [what a pass
  reads](module/README.md#contract) (under `autoRelay`).
* **`push_status` has `recentRate`, and `etaMs` follows it.** `etaMs` was the
  time left at the average pace since the start, which only grows when a push
  slows. It is now the time left at the pace of the last 60 s, and null until
  3 transactions are sent and 10 s have passed, and when the pace is 0.
  `rate` is unchanged. A view shows `etaMs` rounded, and does not redraw it
  at every poll.
* **`autoRelay` can be switched while a push runs.** `configure` with
  `autoRelay` on, and the new `set_auto_relay(enabled)`, no longer answer "a
  push is running". The push is the one sender while it runs (the duties'
  pass relays and finalizes nothing), and `autoRelay` goes on from the tip
  when it has ended, done, failed or cancelled. Turning it off does not stop
  the push. `push_headers` itself is still refused while `autoRelay` is on.

## Moving from v0.3.8 to v0.3.9

* **No redeploy:** the guest is v0.3.5's, and the crates are unchanged.
* **Dependencies:** a Basecamp app pins the module at v0.3.9.
* **`push_status` has two new fields:** `retry` (null, or `{ attempt, of,
  error, nextInMs }` while the push waits to try again after a call that got
  no answer) and `retries` (the tries made again so far); and
  `dutiesLastPassAt`, when the duties' last pass ended (wall-clock ms), the
  loop's heartbeat. A push whose tries are spent ends as `failed`, with
  `lastError` "gave up after 3 tries in a row: …"; a view should show it, and
  must not keep a push as running when `push_status` itself stops answering.
* **Errors that name a module:** "lez_core: no answer within 30 s (…)",
  "lez_core: not answering (64 calls are waiting for it)", "lez_core: another
  transaction has been in flight for over 120 s". They mean the other module
  did not answer; the call may be made again.

## Moving from v0.3.7 to v0.3.8

* **No redeploy:** the guest is v0.3.5's, and the crates are unchanged.
* **Dependencies:** a Basecamp app pins the module at v0.3.8.
* **`push_headers` now returns at once.** It used to answer when the last
  header was in its block, minutes or half an hour later, and every other
  call waited meanwhile. Now it starts a job and answers `{ job, total,
  status }` (`total`: the headers it will push, null if the plan is still
  being read); **poll `push_status()`** (every couple of seconds is plenty)
  for `running`, `sent` of `total`, `rate`, `etaMs` and `lastError`, and
  `push_cancel()` stops it. A push that cannot start (the account is not
  staked, the attestation is not checked, `autoRelay` is on) is still the
  call's error, within a few seconds. A second push while one runs answers
  `{ ok: false, error: "a push is running", status }`. The old `{ from,
  to }` is the status's `heightsDone` once `state` is `done`.
* **Calls no longer wait for each other.** Reads (`headers`, `attestation`,
  `relayer`, `awaiting`, …) answer while a push or the duties send; they
  wait only for the one transaction `lez_core` is sending at that moment.
  `challenge` and `respond` work during a push.
* **New refusals while a push runs:** `relay`, `submit_header` (the same
  headers) answer "a push is running". (Turning `autoRelay` on did too, until
  v0.3.10.)
* **`busy: …`** is now only for `challenge`, `respond` and `tick` while the
  duties' own pass runs; `push_headers` no longer says it.

## Moving from v0.3.6 to v0.3.7

* **No redeploy:** the guest is v0.3.5's, and the crates are unchanged.
* **Dependencies:** a Basecamp app pins the module at v0.3.7.
* **Behaviour change: `autoDefend`, off by default.** v0.3.6 and before
  defended the account's claims and played its challenges on every pass,
  whatever the config. A module upgraded to v0.3.7 does so only with
  `autoDefend` on: **a relayer that wants its claims defended, and a
  challenger that wants its challenge played to the end, must switch it on**
  (`set_auto_defend(true)`), or answer each move itself. A move missed past
  its deadline forfeits the stake or the bond.
* **New calls:** `set_auto_defend(enabled)`, `awaiting()` and
  `respond(program, claim, challenger)`; `dispute_status` and `disputes`
  gain `move`. `respond` answers `busy: …` while the duties' pass runs.

## Moving from v0.3.5 to v0.3.6

* **No redeploy:** the guest is v0.3.5's, and the crates are unchanged.
* **Dependencies:** a Basecamp app pins the module at v0.3.6.
* **`busy: …` from `challenge`, `push_headers` and `tick`** while the
  module's own duties are sending (a pass waits for each transaction's
  block): try again a few seconds later. `dispute_status` and `disputes`
  may answer from the duties' state as the last pass left it.

## Moving from v0.3.4 to v0.3.5

* **Redeploy:** the guest has one arm more (an `Initialize` that is not
  at the root is handed on to it), so its image id changes to
  `6685b44033b6ed49b1ed0431765edd3efcad1d03c13f26041f91ce703a5aaf6f` (the reproducible id, below). A deployed v0.3.1 to v0.3.4 attestation keeps
  working with the crates and the module, but its `Initialize` is
  still the root's form: it cannot be sent through `lez_core`.
* **Dependencies:** `tag = "v0.3.5"` for all three, or keep the crates at
  v0.3.1 to v0.3.4; a Basecamp app pins the module at v0.3.5.
* **New call,** `initialize(checkpoint, pow)`: starts the configured
  attestation from `checkpoint` (borsh, hex, as `checkpoint(top, depth)`
  gives it; empty: the node's last block with a fork bound of 100) and
  `pow` (`unchecked`, or a `PowMode` as JSON), as the configured account.

## Moving from v0.3.3 to v0.3.4

* **No redeploy:** the guest is unchanged, and so are the crates.
* **Dependencies:** `tag = "v0.3.4"` for all three, or keep the crates at
  v0.3.1 to v0.3.3; a Basecamp app pins the module at v0.3.4.
* **New calls,** `headers(program, from, to)` and `push_headers(to_height)`:
  nothing else changes.

## Moving from v0.3.2 to v0.3.3

* **No redeploy:** the guest is unchanged, and so are the crates.
* **Dependencies:** `tag = "v0.3.3"` for all three, or keep the crates at
  v0.3.1 or v0.3.2; a Basecamp app pins the module at v0.3.3.
* **The configured account pays the fees** of every transaction the module
  sends, those no account signs included: it needs a native balance even
  as a watcher that has not challenged yet (finalizing, timeouts).

## Moving from v0.3.1 to v0.3.2

* **No redeploy:** the guest is unchanged, and so are the crates.
* **Dependencies:** `tag = "v0.3.2"` for all three, or keep the crates at
  v0.3.1; a Basecamp app pins the module at v0.3.2.
* **The program check retries an empty read.** An attestation account LEZ
  gives nothing for (lez_core's answer while no LEZ wallet is open, or on
  any wallet error) is `unreadable`, not `not_a_program`, and is checked
  again on the next call. `not_a_program` is an account without the
  loader's header. `program_check::kept_or_new` is the keep-or-recheck rule.

## Moving from v0.3.0 to v0.3.1

* **No redeploy:** the guest is unchanged.
* **Dependencies:** the crates and `monero_attestation_module` at
  `tag = "v0.3.1"`; `monero-attestation-types`'s new feature `loader`
  decodes a program header.
* **The module refuses an unverified attestation.** It sends nothing to an
  attestation whose image id is not the reviewed build's
  (`ATTESTATION_IMAGE_ID`) or that is mutable. A devnet that deploys its
  own build adds `expectedImageId` (its image id, hex) to the module's
  config, and `allowMutable: true` if it redeploys in place.
* **API:** `Config` gains `expected_image_id` and `allow_mutable`
  (construct it with `..Config::default()`); new `program_check`.

## Moving from v0.2 to v0.3

A v0.3.0 `FraudProof` attestation is a new deployment: the program keeps
two more record kinds (pending claims by height, a claim's challengers),
so a v0.2 attestation's pending claims are not indexed, and the image id
changed. An `Unchecked` attestation's records are unchanged, but the image
id is new all the same.

* **Dependencies:** the crates and `monero_attestation_module` at
  `tag = "v0.3.0"`, `monero-randomx` too if used; the module's
  `metadata.json` version is 0.3.0.
* **Messages:** tags 0 to 25 are unchanged; `AdmitBurnSink` (26) is the
  program's to itself. A transaction that slashes a claimant (a `OneStep`,
  `StepVerdict`, `Timeout` or `Concede` it loses) declares the burn sink
  twice, as the attestation's actor and as its native balance; the module
  and `attestation_smoke` do.
* **Records:** `claims_at_key(height)` (`CACHE_CLAIMS` for cache claims)
  and `challengers_key(claim)`; a claim's touches add a record: a header
  claim 0.80M to 0.83M cycles, `ClaimHeaders` of 8 3.03M to 3.24M,
  `FinalizeAll` of 8 2.39M to 2.61M; per header in batches of 8, 5.9M at
  the floor (was 5.5M).
* **The module:** `Config` gains `autoRelay`, `autoWatch` and `batch`
  (default off, off, 8); with either on, the account signs on its own and
  is a hot wallet. New calls and events: [The module's calls](#the-modules-calls).
  The duties keep `duties.json` in the instance's persistence directory.
* **A deployment** (a devnet's script): redeploy the guest, initialize with
  `PowMode::FraudProof(params)`, fund the relayer account with the stake
  and fees, configure the module with `autoRelay` on (and a watcher's with
  `autoWatch`), and call `stake` once.

## Moving from v0.1 to v0.2

A v0.2.0 attestation is a new deployment: the record layout changed (the
stake record and the pending-window record), so a v0.1 attestation's state
does not decode under the v0.2 guest, and the image id changed.

* **Dependencies:** the crates and `monero_attestation_module` at
  `tag = "v0.2.0"` ([Releasing](#releasing)); the module's `metadata.json`
  version is 0.2.0.
* **Messages:** tags 0 to 21 are unchanged. Appended: `SetActsFor` (22),
  `ClaimHeaders` (23), `FinalizeAll` (24), `ExpectAtLeast` (25). `Error`
  appends `EmptyBatch` and `TipTooLow`, so exit codes are unchanged.
* **API:** `Attestation::finalize` returns `Finalized` (`Cache`,
  `Header(HeaderFinalized)`, `Already`, `Stale`) instead of `()`. `Stake`
  gains `acts_for`, `claimed` and `finalized` (construct it with the
  attestation's calls, not by hand). `Chain::insert_settled` takes no
  window closure. New: `claim_headers`, `finalize_all`, `set_acts_for`,
  `FraudState::pending_window`, `PendingWindow`, `ClaimedHeader`;
  in `monero_attestation_types`: `stake_key`, `main_key`, `at_least_checks`,
  `expect_at_least`, `AttestationMessage::declared_records`,
  `HEADER_FINALIZED` (the event selector, SHA-256 of
  `"monero_attestation::HeaderFinalized"`, first 8 bytes; its data is the
  borsh of `HeaderFinalized { claim, block, height, relayer, acts_for }`).
* **Reads:** `Expect` is unchanged. A private transaction should read with
  `ExpectAtLeast` (and declare `declared_records()`), or move to two phases.
* **Relayer links**, the consumer's half (zXMR's design: a link counts only
  when both sides name each other, and either side can withdraw alone):
  * the relayer names whom it relays for here, with `SetActsFor` (the
    module's `set_acts_for`);
  * the consumer lists its relayers on its own records (zXMR: the curator
    on the market record, the operator on the vault record), with calls to
    add and remove them;
  * to count a relayer, the consumer reads its stake record (`stake_key`,
    or the module's `relayer`) and checks `acts_for` names the market's or
    vault's account; `claimed` and `finalized` are lifetime counts until the
    relayer withdraws, and an indexer can count per link from the
    `HeaderFinalized` events, which carry `acts_for` as of finalizing;
  * zxmr_module exposes the link calls and reads, and the UI's columns
    read them.

## Changes from zXMR

* Crates: `zxmr-monero` splits into `monero-evidence` and
  `monero-lightclient`, which re-exports the former, so `zxmr_monero::x`
  becomes `monero_lightclient::x` (`sim` too). `zxmr-randomx` is
  `monero-randomx`; `zxmr_attestation_types` is `monero-attestation-types`
  (`monero_attestation_types`), with zXMR's devnet chain
  (`zxmr_program_core::devnet`) as its `devnet` module.
* **`AttestationConfig::hash` changed:** its domain tag is
  `"Monero attestation config v1"` (was `"zXMR attestation config v1"`).
  Every config hash differs from zXMR's, so a market's `ChainSource` must
  record the new one; no test pins a hash. Other tags (`zXMR attestation:
  header chain v1`, `zXMR work claim v1`, `zXMR output proof v1`, the
  RandomX machine's) are unchanged.
* The guest's image id differs from zXMR's attestation guest.
* `Error` stays one enum, in `monero-evidence`, so the guest's exit codes
  (`1 +` the error's index) are unchanged.

### zXMR migration checklist (done)

* **Dependencies** (pin this repository by `rev` or the `v0.1.0` tag):
  * root `Cargo.toml`: drop `crates/zxmr-monero` and `crates/zxmr-randomx`
    from `members`; `zxmr-monero = { path = ... }` becomes
    `monero-lightclient = { git = ".../logos-monero-attestation", tag = "v0.1.0", default-features = false }`.
  * `crates/zxmr-core`: `zxmr-monero` → `monero-lightclient` (features `std`,
    `sim` keep their names; `zxmr-monero/std` → `monero-lightclient/std`).
  * `program/`: delete `attestation_types`; `zxmr_program_types` depends on
    `monero-attestation-types` (and `monero-lightclient`);
    `zxmr_program_core`, `examples`, `smoke`, `cycles/*` switch likewise;
    `zxmr-randomx` → `monero-randomx` (feature `fraud-proof`).
  * `program/methods/guest`: drop the `attestation` bin (deploy this
    repository's guest instead) or keep building it from
    `monero-attestation-types`; the `[patch.crates-io]` block stays for
    the zxmr guest; `program/vendor/monero-ed25519` stays while zXMR's
    guest needs it.
  * `module/rust-lib`: `zxmr-monero` → `monero-lightclient` by git.
* **Imports:** `zxmr_monero::` → `monero_lightclient::` everywhere (same
  module paths, `sim` included); `zxmr_randomx::` → `monero_randomx::`;
  `zxmr_attestation_types` → `monero_attestation_types`;
  `zxmr_program_core::devnet` can become a re-export of
  `monero_attestation_types::devnet` (feature `devnet`).
* **Deletions in zXMR:** `crates/zxmr-monero`, `crates/zxmr-randomx`,
  `program/attestation_types`, `program/attestation-idl.json`,
  `docs/fraud-proofs.md` (link here), `smoke/src/fraud.rs` and
  `fraud/private.rs` (now `attestation_smoke fraud`/`private-step`),
  the `[programs.attestation]` of `spel.toml` and the `ATTESTATION`
  parts of `program/Makefile`; zxmr-core's `tests/node` stays (zxmr-core's
  regtest uses it).
* **Behaviour:** config hashes change (`"Monero attestation config v1"`), so
  markets' `ChainSource.config_hash` and any fixtures that store one must be
  recomputed; the attestation's image id is this repository's
  (`489d20cd…` locally).
* **Module calls:** `zxmr_module` drops its own `evidence`, `checkpoint`,
  `relay` and `attestation` and calls `monero_attestation_module`'s
  (`evidence(txid)` gives the borsh hex it decodes); add it to
  `module/metadata.json` dependencies and `module/flake.nix` inputs (it
  bundles `tor_module` itself); `module/e2e/logosctl.sh` installs it and
  takes the checkpoint and relaying from it.
* **UI:** the Relay tab and the Markets screen's header status read
  `monero_attestation_module.attestation("")` instead of `zxmr_module`'s.
* **CI:** zXMR's `test`/`clippy`/`msrv` feature flags
  (`zxmr-monero/randomx`, `zxmr-monero/sim`) go; the RandomX and light-client
  tests run here; the `logosctl` job builds or downloads this module's
  `.lgx`; the `no-std` job builds `-p zxmr-core` only.

## Consumers

Programs and apps that read Monero through this attestation. When the read
API changes, these have to follow. Add yours here.

| Consumer | What it checks | Status |
|---|---|---|
| [zXMR](https://github.com/marclawclaw/zxmr): bonded-vault Monero bridge | deposits paid to a vault's reserve (payment proofs), redemptions and handovers paid (justifications), reserve spends (key images), the stall history for its deadlines | prototype, on LEZ v0.4.1; depends on v0.3.0 (crates by tag, `monero_attestation_module` by flake input, this guest deployed by its e2e run) since zxmr e4ccec0, on `Expect`; its Relay page shows disputes. Pending: `ExpectAtLeast` or two phases for its private `ProveDeposit`, and its half of the relayer links ([Moving from v0.1 to v0.2](#moving-from-v01-to-v02)) |
| [logos-xmr-fundraise](https://github.com/marclawclaw/logos-xmr-fundraise): a LEZ token sale for XMR | contributions paid to the sale address within a window of Monero heights (payment proofs), the seller's early spends (key images), the stall history for its registration deadline | prototype on LEZ v0.4.1, on v0.1.0's crates; guest built, not deployed |

## Potential alternatives

Two other ways to verify Monero's proof of work on LEZ, kept on record
because their trade-offs could change. Either would be another attestation
program a consumer names; neither changes a consumer.

### A Monero header zone

Not the current implementation, and not being built.

**What it would be.** A zone on the Logos blockchain whose sequencers
follow Monero and check headers natively, RandomX included, on an ordinary
CPU (a zone is a channel: its sequencers' keys decide what is written, and
the base layer orders and stores its blocks without interpreting them).
The zone would send each header it accepts to LEZ by cross-zone messaging,
to an attestation program that takes headers only from that zone (named at
`Initialize`, covered by the config hash) and keeps checking links,
difficulty, transaction roots and the stall history. Sources:
`logos-blockchain` (`core/src/mantle/ops/channel/`,
`core/src/mantle/channel.rs`) and `logos-docs`
(`docs/blockchain/concepts/about-zones.md`).

**Why it is not the current implementation.**

* **It needs cross-zone messaging into LEZ**, which LEZ shipped in v0.3.2
  and removed before v0.4.0
  ([logos-execution-zone#1147](https://github.com/logos-blockchain/logos-execution-zone/pull/1147),
  `logos-execution-zone` 3266687be, 2026-11-24); it is being redesigned.
  Fraud proofs need nothing from Logos.
* **It trusts the zone's sequencers** in place of one honest watcher. If
  they sent a forged header, anyone with a Monero node would see it, but
  nothing on LEZ could prove it without RandomX or a fraud-proof dispute,
  so a market's `exposure_cap` would have to stay below the cost of
  corrupting the zone. Sequencing shared by independent operators, or a
  threshold of their signatures per header, would raise that cost.

**What would make it worth revisiting.**

* **Cost.** Markets that trust the zone for RandomX can trust it for
  difficulty too, so the program on LEZ would keep about 100 bytes a header
  (hash, height, transaction root, cumulative work) plus links and the
  stall history: roughly 10 to 50 times cheaper per header than the
  fraud-proof attestation's 13.8M (an estimate). The zone could also send
  only the headers a program needs, or a batch under one root.
* **Latency.** No challenge window: a header is usable once LEZ applies
  the zone's message.
* **Cross-zone messaging returning to LEZ.** The same trust is possible
  today without it: a committee (the people who would run the zone) signs
  headers or batch roots with a threshold of keys, anyone submits the
  signed batch, and a LEZ program checks the signatures, a few million
  cycles per batch.

The two also combine: the zone can be a relayer of the fraud-proof
attestation, so its headers land fast in the usual case and stay
disputable.

| | Fraud proofs (the attestation) | A Monero header zone (alternative) |
|---|---|---|
| Who must be honest | One online watcher with a bond, and LEZ not censoring it for a response window | The zone's sequencers (and LEZ's, as always) |
| A forged header | Disproved on LEZ, the relayer's stake slashed | Visible to anyone, punishable by nobody on LEZ |
| Delay a header adds | Its challenge window, longer if disputed | Delivery from the zone |
| Who can relay | Anyone, on a stake | The zone's sequencers |
| Needs from Logos | Nothing | Cross-zone messaging into LEZ (removed, being redesigned), or a signing committee |
| Cost per header on LEZ | 13.8M, 5.5M in batches of 8 (measured) | about 10 to 50 times less (estimate) |
| A market's main defence | Watchers and LEZ's censorship resistance | `exposure_cap` below the cost of corrupting the zone |

### Validity proofs of headers (zk)

Not the current implementation, and not being built.

**What it would be.** Each header's RandomX hash proven in a zkVM, and the
proof checked on LEZ: by recursion, or wrapped into a private transaction,
since a program's cap is about 10M cycles. No claims, bonds or disputes: a
header with a valid proof is final as it lands.

**Prior work.** [chainjump/randomx-sp1](https://github.com/chainjump/randomx-sp1)
proves one light-mode RandomX hash in SP1, with the proof checked on
Ethereum. By its own account that is about 6.5G SP1 cycles for one hash,
building the 256 MiB cache included. It proves the hash only, not that the
block is on Monero's chain (links, difficulty and the transaction root
would still be checked as the attestation does now). Not measured here.

**Why it is not the current implementation.** The cost: billions of
cycles per header, with a Monero block every two minutes, and the proving
time that comes with it, which would hold every header back by at least
that long.

**What would make it worth revisiting.**

* **Cheaper proving:** zkVM precompiles for RandomX's floating point and
  AES, GPU proving, or prover markets.
* **The hybrid:** a claimant answers a challenge with one validity proof
  in place of the dispute's rounds
  ([Possible optimisations](#possible-optimisations)), so a proof is paid
  for only when a header is disputed.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in this work,
as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.
