# logos-monero-attestation

A Monero light client on LEZ: the state attestation program, which follows
Monero's headers and lets other programs check that a transaction, a payment
or a key image is on Monero's chain, and the Logos core module that relays
headers to it.

It comes from [zXMR](https://github.com/marclawclaw/zxmr), a bonded-vault
Monero bridge, which reads Monero through it. It is useful without zXMR too:
for example, a LEZ token sale that takes XMR directly
([zXMR's docs/xmr-sale.md](https://github.com/marclawclaw/zxmr/blob/master/docs/xmr-sale.md)).

Status: the code is being moved here from zXMR. Until then, see zXMR's
`crates/zxmr-monero`, `program/attestation_types` and `module/`.

## Consumers

Programs and apps that read Monero through this attestation. When the read
API changes, these have to follow. Add yours here.

| Consumer | What it checks | Status |
|---|---|---|
| [zXMR](https://github.com/marclawclaw/zxmr): bonded-vault Monero bridge | deposits paid to a vault's reserve (payment proofs), redemptions and handovers paid (justifications), reserve spends (key images), the stall history for its deadlines | prototype, on LEZ v0.4.1 |
| [logos-xmr-fundraise](https://github.com/marclawclaw/logos-xmr-fundraise): a LEZ token sale for XMR | contributions paid to the sale address within a window of Monero heights (payment proofs), the seller's early spends (key images), the stall history for its registration deadline | started |

The section below is copied from zXMR's README.

## Checking Monero's proof of work: fraud proofs or a zone

Everything a zXMR market knows about Monero comes from its attestation
program, and that program checks everything about a header **except its proof of
work**:

* the links between blocks;
* median timestamps;
* the difficulty rule and cumulative work;
* transaction roots.

Without the proof of work a fake chain costs nothing to make, so the one
built here is devnet-only (`PowMode::Unchecked`).

The check exists: `zxmr-monero`'s `randomx` feature verifies RandomX with
the reference library, and it is tested on mainnet blocks. It cannot run
where it is needed:

* **Not in a LEZ program.** A light-mode RandomX check needs a 256 MiB
  cache built from a seed that changes every 2048 blocks. Then it runs
  about 16,000 cache-derived reads and about 4 million instructions of a
  random program, with floating point that the zkVM can only emulate.
  That comes to roughly a billion cycles or more per header (my
  estimate), 100 to 1,000 times the 10M cap. No program can hold the
  cache between messages.
* **Not in LEZ itself.** LEZ sequencers will not verify Monero headers.

That leaves two paths. Both fit the bridge as it is: each is a different
attestation program, which a curator names when opening a market, and
neither changes the bridge.

### Path 1: a Monero header zone

**Blocked** until cross-zone messaging is back in LEZ: it was removed in
[logos-execution-zone#1147](https://github.com/logos-blockchain/logos-execution-zone/pull/1147)
("needs further research while introduces security holes"), and is being
redesigned.

A custom zone on the Logos blockchain runs sequencers that verify Monero
headers natively, RandomX included, and sends the headers it accepts to
LEZ by cross-zone messaging.

**What a zone gives.** On the Logos blockchain a zone is a channel: anyone
can create one, and its sequencers' keys decide what is written to it.
The base layer orders and stores the zone's blocks. It does not interpret
them, and it requires no validity proof. So RandomX does not come back as
a proof problem: the zone's nodes check it on an ordinary CPU.

Sources: `logos-blockchain` (`core/src/mantle/ops/channel/`,
`core/src/mantle/channel.rs`) and `logos-docs`
(`docs/blockchain/concepts/about-zones.md`).

**Cross-zone messaging.** Zone A sends a message to zone B, and B's
sequencer applies it in B's VM, where a program receives it as coming
from A. Nothing is verified on the way: the receiving program trusts the
sequencers of both zones, as anything in a zone already trusts that
zone's sequencers.

Here, the Monero zone sends each accepted header to LEZ. An attestation
program on LEZ accepts headers only from messages that come from that
zone. It is named at its `Initialize` and covered by its config hash.
The program keeps checking links, difficulty and transaction roots, and
keeps the stall history.

LEZ shipped this messaging between LEZ zones in v0.3.2, then removed it
before v0.4.0 (`logos-execution-zone` 3266687be, 2026-11-24). It is being
redesigned, so the Monero zone has to wait for it.

```mermaid
flowchart LR
    M[Monero network] -->|blocks| Z
    subgraph Z [Monero header zone]
        V[Sequencers check RandomX,<br/>links and difficulty natively]
    end
    Z -->|zone blocks| LB[(Logos blockchain:<br/>orders, stores,<br/>does not interpret)]
    Z -->|cross-zone message:<br/>accepted header| S
    subgraph LEZ
        S[LEZ sequencer<br/>applies the message<br/>in LEZ's VM]
        A[Zone attestation program<br/>takes headers only from<br/>the Monero zone; checks links,<br/>difficulty, tx roots]
        B[zXMR bridge]
        S --> A
        A -->|Expect: chain state| B
    end
    W[Anyone with a Monero node] -.->|can recheck,<br/>cannot prove a lie on LEZ| A
```

**Trust.** Markets on this attestation trust the Monero zone's sequencers,
on top of LEZ's, which LEZ users trust already. If the zone's sequencers
send a fake header, every market on that attestation mints against it.
Anyone running a Monero node can see the lie, but nothing on LEZ can
prove it: that needs RandomX again, or a dispute as in path 2.

How much that trust is worth depends on how the zone is run. Several
operators, ideally independent of the curators, could share sequencing
through the blockchain's planned decentralized sequencing, or by having
each header signed by a threshold of them before the zone accepts it.
Until then a market's `exposure_cap` is its main defence, kept below what
it would take to corrupt the zone. A zone that stops sending only stalls
the attestation, and the stall history already pauses deadlines for that.

**What it needs.**
* Cross-zone messaging from any zone to LEZ, from Logos' redesign.
* The zone itself: a node that follows Monero, checks headers with the
  `randomx` feature, and sends them on.
* An attestation program on LEZ that takes headers from the zone's
  messages in place of checking proof of work. It reuses the light
  client.
* Saying plainly, in this README and zXMR's `docs/curated-markets.md`, that a
  market on it trusts the zone's sequencers.

It is fast: a header is usable as soon as LEZ applies the zone's message.

### Path 2: optimistic headers with fraud proofs

This is the path being built. The design, its attacks and its stages are in
[docs/fraud-proofs.md](https://github.com/marclawclaw/zxmr/blob/master/docs/fraud-proofs.md).

The attestation program stays on LEZ and stays permissionless, but it
stops checking proof of work itself. It accepts a header on a bond and
treats it as **pending**. If nobody disputes the header within a challenge
window, it becomes **final**. A dispute narrows the header's RandomX
computation down to one step, and the program checks only that step.
Neither side has to run RandomX on LEZ: they run it off-chain, the way
any Monero node already does.

```mermaid
stateDiagram-v2
    [*] --> Pending: Submit (bond, all checks but PoW)
    Pending --> Final: challenge window passes undisputed
    Pending --> Disputed: Challenge (bond)
    Disputed --> Pending: submitter wins, takes the challenger's bond; window resumes
    Disputed --> Rejected: challenger wins, takes the submitter's bond
    Rejected --> [*]: header and its descendants dropped
    Final --> [*]: usable as evidence by markets
```

**What the step machine is.** RandomX in light mode is written as a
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
790,000 (estimates), so bisection takes about 20 to 23 rounds. Each move
has a response deadline, and whoever misses one loses.

```mermaid
sequenceDiagram
    autonumber
    participant S as Relay (submitter)
    participant A as Attestation program (LEZ)
    participant C as Watcher (challenger)
    participant B as zXMR bridge
    S->>A: Submit(header, final state root, bond)
    Note over A: Checks links, difficulty, tx root and that<br/>the claimed hash meets the difficulty.<br/>Header pending.
    C->>C: Recompute RandomX off-chain: hash differs
    C->>A: Challenge(header, bond)
    Note over A: Header disputed. Agreed: start state (step 0).<br/>Disputed: claimed final state (step N).
    loop about 23 rounds, each with a deadline
        S->>A: State root at the midpoint step m
        C->>A: Agree or disagree with it
        Note over A: Keeps the half where they disagree
    end
    Note over A: Narrowed to step i: both agree on state i,<br/>disagree on state i+1
    S->>A: State i's touched registers and memory, with Merkle proofs
    Note over A: Runs one step from state i and<br/>compares with the submitter's state i+1
    alt submitter's state i+1 is wrong
        A->>C: Submitter's bond
        Note over A: Header and its descendants rejected
    else submitter's state i+1 is right
        A->>S: Challenger's bond
        Note over A: Header back to pending, its window resumed
    end
    B->>A: Expect: reads only final headers
```

**How the bridge sees it.** The bridge does not change. A market names
this attestation like any other, and the attestation shows markets only
final headers: its tip is the heaviest chain of final headers. A dispute
holds the tip back, and a tip that lags pauses the market's deadlines
like any other stall, through the stall history the attestation already
keeps. A fake branch falls with its first header: one successful
challenge rejects every header built on it.

**Trust.** At least one honest watcher must be online, able to recompute
RandomX (any Monero node can), funded for a challenger's bond, and able
to get its moves into LEZ before each deadline. So it also relies on LEZ
not censoring the watcher for a whole response window. Nobody else is
trusted, and anyone can submit or challenge.

**Costs and limits.**

* **Latency.** A deposit waits for its Monero confirmations and then for
  the challenge window of the last header it needs. A window of a few
  hours adds that much to each deposit.
* **Griefing.** Disputing an honest header costs the challenger its bond,
  but it holds that header back for the whole dispute: about 23 rounds
  times two response windows, or about two days with hour-long windows.
  Splitting each range into more than two parts per move cuts the rounds,
  at the cost of bigger messages. Shorter windows cut it further but give a
  censored watcher less time.
* **Spam.** Every fake header costs its submitter a bond, but a watcher
  must hold enough to challenge each fake at once. Bonds have to be sized
  against both.
* **Cache sharing.** The cache depends only on the seed, which changes
  every 2048 blocks. Its root is claimed once per seed and disputed
  separately, and each header's computation starts from it. A header
  becomes final only once its seed's cache claim is final.
* **Work to build it.** This path needs:
  * RandomX written as a step machine, with floating-point results
    identical to Monero's;
  * Merkle commitments over its state, and the one-step check in the
    attestation guest;
  * the dispute state machine;
  * a watcher that runs next to a Monero node.

  It is the same kind of machine as Optimism's and Arbitrum's fault
  proofs, applied to one function.

### Comparing the paths

| | Path 1: header zone | Path 2: fraud proofs |
|---|---|---|
| Who must be honest | The Monero zone's sequencers (and LEZ's, as always) | One online watcher with a bond (and LEZ's sequencers not censoring it) |
| A lie | Visible to anyone, punishable by nobody | Disproved on LEZ, liar loses its bond |
| Delay a header adds | Delivery from the zone | Its challenge window, longer if disputed |
| Who can relay | The zone's sequencers | Anyone, on a bond |
| Needs from Logos | Cross-zone messaging into LEZ (removed, being redesigned): **blocked** | Nothing |
| Size of the work | Zone node, zone attestation program | RandomX step machine, one-step check, disputes, watcher |
| Main defence of a market | `exposure_cap` below the cost of corrupting the zone | Watchers and LEZ's censorship resistance |

The two paths combine: the zone can be the submitter in path 2, so its
headers are fast in the usual case and still disputable.


## Cost on LEZ: path 1 is likely much cheaper

Estimates, not measurements. Path 2's numbers are measured at the floor fee
([zXMR's docs/fraud-proofs.md](https://github.com/marclawclaw/zxmr/blob/master/docs/fraud-proofs.md)).

* **Path 2 costs about 18.2M per header** (claim 7.9M, finalize 10.3M), or
  about 13.1G a day. Most of it is moving difficulty windows: about 12 KB
  per header, so the program can check difficulty and each header's proof
  of work without trusting anyone. Every header has to be relayed, whether
  anything needs it or not.
* **Path 1 can skip most of that.** Markets on a zone attestation already
  trust the zone's sequencers to check RandomX, so they can trust them for
  difficulty too. Then the program on LEZ needs only each header's hash,
  height, transaction root and cumulative work: about 100 bytes per header,
  plus links and stall history. That's roughly 10 to 50 times cheaper per
  header. The zone could also send headers only when a program needs one,
  or a batch committed under one root, so LEZ pays only for headers that are
  used. Path 2 can't do that, because its difficulty check needs every
  header.
* **Path 1 is also faster:** there's no challenge window. A header is usable
  once LEZ applies the zone's message, rather than about 6 hours later.
* **What path 1 costs instead:**
  * running the zone's sequencers, which is off-chain CPU;
  * the zone's own blocks on the Logos blockchain;
  * trust: a lie by the zone is visible to anyone but punishable by nobody,
    so a market's `exposure_cap` has to stay below the cost of corrupting
    the zone.

**Path 1's trust model doesn't need cross-zone messaging.** A committee of
operators, the same people who would run the zone, can sign headers or batch
roots with a threshold of keys. Anyone submits the signed batch, and a LEZ
program checks the signatures. The trust is the same as a zone's.
Cross-zone messaging only replaces the signature check with the zone's
sequencer applying the message. Checking a threshold of signatures in the
zkVM costs a few million cycles. Signing one root per batch spreads that
cost over the whole batch. This could be built today, while Logos
redesigns cross-zone messaging.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in this work,
as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.
