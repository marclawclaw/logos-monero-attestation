# MONERO-ATTESTATION

| Field | Value |
| --- | --- |
| Name | Monero Attestation: an optimistic Monero light client on LEZ with fraud proofs |
| Slug | TBD |
| Status | raw |
| Category | Standards Track |
| Editor | TBD |
| Contributors | TBD |

<!-- timeline:start -->

## Timeline

<!-- timeline:end -->

## Abstract

This document specifies the Monero attestation,
a program on the Logos Execution Zone (LEZ) that follows the Monero chain as a light client
and lets other LEZ programs check that a Monero block, and therefore a transaction in it,
is on Monero's main chain.
Anyone may feed it block headers, and the heaviest chain of accepted headers is its main chain.
On every header the program checks the links between blocks, the median-timestamp rule,
Monero's difficulty rule and cumulative work, and the transaction root.
It does not check the header's proof of work, RandomX, itself,
because a RandomX hash costs two orders of magnitude more than one LEZ transaction may spend.
It verifies the proof of work optimistically, as an optimistic rollup verifies its state.
A staked relayer claims a header together with its RandomX hash.
The claim is pending for a challenge window and becomes final if nobody disputes it.
A challenger who has recomputed the hash and found the claim false posts a bond and opens a dispute.
The dispute bisects the RandomX computation, written as a deterministic step machine
whose states are committed by Merkle roots,
down to a single step, which the program re-executes.
The loser forfeits its stake or its bond.
Only final headers reach the chain that consumers read.

The security of the attestation does not rest on the relayers.
It rests on one honest watcher who recomputes RandomX,
holds a bond, and gets its messages into LEZ within each response window.
This document specifies the objects, the state machines, the messages,
the value flows (stake, bond, slashing, burn), the timing rules
and what a relayer, a watcher and a consumer must do for the guarantees to hold.

## Motivation

A program on LEZ that accepts Monero evidence, for example a bridge that releases funds
against a proof that a payment was made on Monero, needs to know which Monero blocks are real.
LEZ does not follow Monero, and a LEZ program cannot verify Monero's proof of work directly:
RandomX in light mode needs a 256 MiB cache built from a seed that changes every 2048 blocks,
then about 16,000 cache-derived reads and about 4 million VM instructions with floating point per header.
The program cap is 10 million cycles per transaction.
A header check therefore cannot run in a LEZ program.

Three ways to obtain Monero's chain state on LEZ were considered:
a committee or a zone that checks RandomX natively and tells LEZ (trusting its operators),
a zero-knowledge proof of every header's RandomX hash (billions of proving cycles per header at present),
and a fraud-proof scheme in which the program checks only the one step two parties disagree on.
This document specifies the third.
It needs nothing from the rest of the Logos stack,
it lets anyone relay on a stake,
and its trust assumption is one online honest watcher instead of an honest committee.
The price is latency: a header is final only after its challenge window.

## Format Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL"
in this document are to be interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt).

This document describes the program and its crates as of commit `343eafd` of
[`logos-monero-attestation`](https://github.com/marclawclaw/logos-monero-attestation) (release v0.3.7):
the attestation guest at v0.3.5 (reproducible image id
`6685b44033b6ed49b1ed0431765edd3efcad1d03c13f26041f91ce703a5aaf6f`),
the crates `monero-lightclient`, `monero-randomx`, `monero-attestation-types` and `monero-evidence`,
and the off-chain duties of `monero_attestation_module` only where they decide
whether a participant keeps the protocol's guarantees.
No `FraudProof` attestation is deployed yet.
Where behaviour is not decided or not implemented, the text says "not specified yet"
and [Future Work](#future-work) lists it.
Where the design documents (`README.md`, `docs/fraud-proofs.md`) and the code differ,
the code is followed and [Appendix A](#appendix-a-divergences-from-the-design-docs) lists the difference.

Messages are borsh-encoded, and the tag byte is the index of the variant in `AttestationMessage`
(`crates/monero-attestation-types/src/lib.rs`).
This document names the encoding once and does not repeat byte layouts: the code is the reference for them.

### Terminology

- **LEZ:** the Logos Execution Zone. It runs programs as RISC Zero guests
and keeps accounts, one of which is the program's root.
- **Native token:** LEZ's native token. Stakes, bonds, rewards and burns are in it,
in base units, as `u128`.
- **Attestation, attestation program:** the program specified here, deployed once per configuration.
Several attestations may exist side by side; a consumer names one.
- **Root, root actor:** the program's account `state_account(program)`, a program-derived account (PDA)
with seed `"state"`. It holds the **head** (`AttestationHead`): the chain's tip and fork bound,
the published **config** and the **stall history**.
It also holds, in its native balance, every stake and bond (the **vault**).
- **Record:** one keyed value of the attestation's state, held in an account of its own,
whose seed is `SHA-256(stored key)`. The stored key is a one-byte table tag followed by the borsh of the record's key.
The record kinds are listed in [State](#state).
- **Record claim:** a message names the records it uses and the value it says each holds (`claims` in the message fields).
The root checks them. They are not related to work claims below.
- **Burn sink:** the native balance of the program's PDA with seed `"burn"`.
The program never spends from it and no key controls it. Funds sent there are out of circulation.
- **Header:** a serialized Monero block header, together with the root of the block's transaction tree and the transaction count.
Their hash is the block hash.
- **Block, final block, pending block:** a final block is in the attestation's chain.
A pending block has at least one pending header claim and is not final.
The attestation's chain contains final blocks only.
- **Work claim, claim:** a statement by a staked relayer that running the RandomX step machine on given input ends in a given result.
A **cache claim** is about the cache part (once per seed), a **header claim** about the hash part (once per header).
- **Pending, final, rejected, stale (claims):** see [Claims](#claims).
- **Relayer, claimant:** an account that holds a stake and makes work claims.
- **Challenger:** an account that posts a bond and opens a dispute on a pending claim.
- **Watcher:** an off-chain participant that recomputes RandomX and Monero's chain and finds false claims.
A challenger is a watcher that acted on what it found.
- **Dispute:** the bisection game between a claimant and one challenger on one claim. Its id is `(claim id, challenger)`.
- **Step machine:** RandomX light mode written as a deterministic sequence of bounded steps over a committed state.
- **Root (of the step machine), step root:** a 32-byte commitment to a state of the step machine.
To avoid confusion this document calls the program's account the **root actor** and a state commitment a **step root**.
- **Seed block, seed hash `K`:** the Monero block at `seed_height(h)` whose hash keys RandomX for blocks at height `h`.
- **`R`:** the RandomX hash of a block's hashing blob under its seed hash.
- **Challenge window `W_c`, response window `W_r`, stake `S`, bond `B`, burn share `b`, split `k`, fork bound `d`, withdraw delay `D_w`:**
the config values of [Parameters](#parameters). `b = burn_bps / 10000`.
- **Clock units:** the unit of every time in the program. `second` clock units make one second; for LEZ it is 1000, so times are milliseconds.
- **Message time `now`:** the time a message states, in clock units; see [Time](#time).
- **`H`:** the hashes used are named where they occur: Keccak-256 for Monero block hashes and for the config hash and claim ids,
SHA-256 for step roots, programs hashes, the machine id and the record seeds.

### Assumptions

The guarantees of the attestation hold under these conditions. They are the trust model, not caveats of it.

- **A1, Monero's hash power.** A majority of Monero's hash power is honest.
A proof of work shows that work was done, not that the transactions in the block are valid.
The attestation does not check the miner transaction or any other transaction's validity.
- **A2, one honest watcher.** For every false claim and every challenge window,
at least one watcher is honest and does the following: it finds the claim false in time;
a person decides to challenge (see [Watching](#watching-and-detection));
it holds the challenger's bond and the fees; and it makes every move of the dispute before its deadline.
"In time" is made precise in [Security Considerations](#security-considerations).
- **A3, LEZ includes the messages.** LEZ includes the messages of an honest watcher and of an honest claimant
before each response deadline. A sequencer that withholds a party's messages for a whole response window
can make that party lose a dispute.
- **A4, the program is the reviewed program.** A consumer checks that the attestation's program image is the reviewed build
and immutable ([Deployment](#deployment-and-verification)) before relying on it. The program has no admin and no upgrade path.
- **A5, the checkpoint is true.** The initializer chooses the checkpoint. The config hash commits to the checkpoint's last block
but not to the earlier checkpoint entries or the seed hashes it supplied (see [Initialization](#initialization)).
A consumer verifies the head and the records an initializer wrote against Monero, or trusts the initializer.
- **A6, the step machine is Monero's RandomX.** `monero-randomx` computes the same hash as Monero's reference RandomX
(tested against the reference library's vectors and mainnet blocks).
A bug in either side of that equality is a protocol failure.
- **A7, LEZ's clock.** LEZ block timestamps are close to real time.
A message's stated `now` is bounded below by its block's time minus 120 seconds ([Time](#time)); nothing else is assumed.
- **A8, the hash functions.** SHA-256 and Keccak-256 are collision resistant.
- **A9, sizing.** The deployer sized the stake, the bond and the windows as [Parameters](#parameters) and [Economics](#incentives-and-economics) say.
The program does not check that.

## Roles

- **Deployer, initializer.** Anyone. Sends `Initialize` once, and thereby fixes network, checkpoint, fork bound, proof-of-work mode and all fraud-proof parameters.
There is no administrator afterwards.
- **Relayer (claimant).** Stakes `S`, then claims caches and headers, finalizes its claims, and answers disputes on them.
A relayer is paid nothing by the protocol; see [Economics](#incentives-and-economics).
- **Watcher.** Runs a Monero node and the RandomX step machine and checks every pending claim.
- **Challenger.** A watcher's account that posted a bond on a claim. It chooses the part of each bisection and may take the claimant's timeout.
- **Anyone.** `Finalize`, `FinalizeAll`, `Timeout`, `CloseDispute`, `DropClaim`, `Withdraw` and `Prune` have no signer.
Whoever sends them pays the fees.
- **Consumer.** A LEZ program (a bridge, a token sale) that reads the attestation in the same transaction with `Expect` or `ExpectAtLeast`
and, off-chain, its client.
The consumer's own rules (exposure caps, confirmations) are outside this document.
- **LEZ sequencer.** Orders and includes messages. Trusted for inclusion only (A3).
- **Monero node.** The watcher's and the relayer's source of the true chain.

## Flow

1. **Deployment.** The initializer builds the guest reproducibly, deploys it with the immutable flag,
and sends `Initialize` with a checkpoint of at least 735 consecutive Monero blocks and `PowMode::FraudProof(params)`.
The config hash is published. A consumer records the config hash, network and image id it checked.
2. **Stake.** A relayer sends `Stake`: `S` moves from its native balance to the vault.
3. **Cache claim.** For each RandomX seed epoch (2048 blocks) a relayer sends `ClaimCache` with the cache's root,
its superscalar programs and the step count. The claim is pending for `W_c`.
4. **Header claims.** The relayer sends `ClaimHeader` or `ClaimHeaders` (a batch, parents first) with, for each block,
the serialized header, its transaction root and count, `R`, the step count, the cache claim and, if the parent is pending, the parent claim.
The program runs every header check but the proof of work, checks that `R` meets the difficulty it computed, and records a pending claim.
5. **Watching.** Watchers recompute the cache and each `R` and compare. A watcher also compares each block with its Monero node's chain.
6. **Finalization.** After `W_c` of un-paused time, with no dispute open, anyone sends `Finalize` or `FinalizeAll`.
A header becomes final when its cache claim and its parent block are final.
It joins the chain, and the tip moves if the chain is now the heaviest.
7. **Dispute (only if a claim is false or wrongly challenged).** A challenger sends `Challenge` with the bond.
The claimant and the challenger alternate `Bisect` and `Choose` until the range is one step.
The claimant sends `OneStep` with a witness. The program runs the step and pays the winner.
A party that misses a deadline loses to `Timeout`.
8. **Consumers read.** A consumer program sends the root an `Expect` or `ExpectAtLeast`
in the same transaction as its own message, and uses the checked values.
9. **Leaving.** A relayer sends `Unstake`, and after `D_w`, with no claim pending, anyone sends `Withdraw`.

```mermaid
sequenceDiagram
    autonumber
    participant I as Initializer
    participant R as Relayer (claimant)
    participant A as Attestation program (LEZ)
    participant W as Watcher (challenger)
    participant C as Consumer program

    I->>A: Initialize(checkpoint, FraudProof params)
    R->>A: Stake (S into the vault)
    R->>A: ClaimCache(seed key, cache root, programs, steps)
    R->>A: ClaimHeaders(headers with R and steps, cache claim, parent claim)
    Note over A: Checks links, timestamps, difficulty, tx root,<br/>fork bound and that R meets the difficulty.<br/>Claims are pending, blocks are not yet in the chain.
    W->>W: Recompute RandomX and compare with the node
    alt every claim is true and nobody challenges
        Note over A: Challenge window W_c passes with no dispute open
        R->>A: FinalizeAll (anyone may send it)
        Note over A: Blocks join the chain, the tip may move
    else a claim is false and a person challenges
        W->>A: Challenge(claim) with the bond B
        Note over A: Window paused, dispute opens, claimant to move
        loop until the range is one step, each move within W_r
            R->>A: Bisect(roots splitting the range into k parts)
            W->>A: Choose(first part whose end root is wrong)
        end
        R->>A: OneStep(witness)
        alt the step gives the claimed root
            A-->>R: the challenger's bond B
        else the step gives another root, or the claimant misses a deadline
            A-->>W: B plus S minus the burnt share
            Note over A: Stake slashed, claim rejected,<br/>the burnt share goes to the burn sink
        end
    end
    C->>A: Expect or ExpectAtLeast, in the consumer's own transaction
    Note over C,A: Reads final blocks only
```

## State and Message Execution

### State

The attestation's state is the head in the root actor and 15 kinds of record,
each in an account of its own (`crates/monero-lightclient/src/chain.rs` `tags`, `fraud.rs` `tags`).

| Tag | Record | Key → value | Written by |
| --- | --- | --- | --- |
| head | Head (`AttestationHead`) | tip entry, lowest indexed height `base`, fork bound `d`, network, config hash; config; stall history | every message that changes the chain, the clock or a stall |
| `0x01` | `ENTRY` | block hash → (hash, parent hash, height, timestamp, cumulative difficulty) of a final block | `Finalize`, `Submit`, `Initialize`, `Prune` |
| `0x02` | `MAIN` | height → hash of the main-chain block | as above |
| `0x03` | `WINDOW` | block hash → fork height and difficulty window of a final block off the main chain | as above |
| `0x04` | `SEED` | height → hash of a RandomX seed block below the height index | `Initialize`, tip moves |
| `0x05` | `MAIN_WINDOW` | one record: timestamps and difficulties of the last `735 + d` main-chain blocks, and the cumulative difficulty | every finalized header that grows the main chain |
| `0x06` | `ORPHAN` | block hash → height, a marker left by `Prune` | `Prune` |
| `0x07` | `PENDING` | block hash → pending block: entry, header, tx root and count, seed hash, difficulty, number of its claims | `ClaimHeader(s)`, `Finalize`, drops |
| `0x08` | `PENDING_WINDOW` | block hash → the difficulty window up to a pending block, whole or as a delta of at most 16 blocks | as above |
| `0x09` | `CLAIM` | claim id → work claim (work, steps, claimant, challenge clock, open disputes, pending or final) | claims, `Challenge`, `Finalize`, disputes |
| `0x0a` | `CLOSED` | claim id → `Rejected` or `Stale`, kept for good | rejection, stale, `DropClaim` |
| `0x0b` | `DISPUTE` | (claim id, challenger) → dispute (bond, range, step roots, whose turn, deadline) | disputes |
| `0x0c` | `STAKE` | relayer → stake (amount, pending claims, status, `acts_for`, claimed and finalized counts) | stake messages, claims, finalizing, slashing |
| `0x0d` | `PROGRAMS` | cache claim id → the eight superscalar programs (about 31 KB) | `ClaimCache` |
| `0x0e` | `CLAIMS_AT` | height (`u64::MAX` for cache claims) → pending claim ids there | claims, closing |
| `0x0f` | `CHALLENGERS` | claim id → challengers with an open dispute on it | disputes |

The indexes `CLAIMS_AT` and `CHALLENGERS` exist because LEZ has no way to list accounts: a watcher finds the claims to check,
and a claimant finds the disputes it must answer, from them.
The pending-window records and `MAIN_WINDOW`'s size are costs of keeping difficulty checkable without trusting anyone;
they are not otherwise part of the protocol.

Two accounts hold value and no records: the **vault** (the root actor's native balance, which holds every stake and open bond)
and the **burn sink**.

### Message execution

Every message is sent to the root actor, with these exceptions: `Apply`, `Check` and `AdmitBurnSink` are sent by the root to records or to the burn sink;
`ProveStep` is sent to an actor of the program other than the root; `StepVerdict` is sent to the root by such an actor;
`Initialize` may be sent to the sender's own actor, which forwards it to the root.

A message that changes or reads records carries **record claims**: the stored key of every record it uses and the value the sender says it holds (or "absent").
Claims MUST be in strictly increasing key order.
The root builds a partial state from the head and the claims, runs the operation on it, and sends each claimed record an `Apply`
with the value it must hold and what to write (keep, put, delete).
A record that does not hold what was claimed fails the whole transaction. So does a run that needs a record that was not claimed,
or changes one that was not claimed.
No record is read or written outside the claims, and the root's own state changes only through the operation.

A transaction that the program refuses (a `monero_lightclient::Error`) halts with exit code `1 +` the index of the error and changes nothing;
it pays the cycles it ran. A malformed message or a claim that is false or missing makes the guest panic and pays the whole cycle budget.

Consequences for participants:

- Records are shared. Two messages prepared on the same record, in the same block or in blocks between preparation and inclusion,
conflict: the later one fails. A party MUST re-read the records and resend, and a deadline does not move meanwhile.
Every finalized header that extends or reorganises the main chain rewrites the main window record,
so finalizing messages conflict with each other, and with any claim or finalizing prepared before it that read that record.
- A party signs as its **actor under the program**, `(party account, program)`.
A message that moves the party's native balance (`Stake`, `Challenge`) needs its native-balance actor to sign as well; the root lends that grant to a native `Transfer`.
- Payouts leave the vault by a native transfer from the root under the root's seed.
The transaction MUST declare each payee's native-balance actor, or the credit fails the transaction.
A burn also declares the burn sink's actors; the root admits the sink with `AdmitBurnSink`.
- The program does not charge protocol fees. LEZ fees (execution gas and bytes) are paid by the sender of each transaction
and not by the program; the program pays no fee to anyone.

### Time

LEZ gives a program no clock. A message states `now`, in clock units, and the program uses it:

- a message with a time window is valid only in a block whose timestamp `t` satisfies `now ≤ t < now + MAX_CLOCK_SKEW`,
`MAX_CLOCK_SKEW = 120,000` ms. `StepVerdict`'s window is `now ≤ t < now + MAX_PROVING_SKEW`, `MAX_PROVING_SKEW = 3,600,000` ms.
`CloseDispute`, `DropClaim`, `Prune`, `SetActsFor`, `Expect` and `ExpectAtLeast` carry no time and have no window.

So a stated time is never later than its block's time, and at most 120 seconds earlier (one hour for `StepVerdict`).
Every deadline and window is a comparison of stated times, which gives these rules:

1. A check that something has *passed* (a `Timeout`: `now > deadline`; a `Finalize`: counted time `≥ W_c`; a `Withdraw`: `now ≥ since + D_w`) cannot be met early by understating.
2. A check that something has *not* passed (a move: `now ≤ deadline`; a `Challenge`: counted time `< W_c`) can be met up to 120 seconds late.
3. A mover's stated time sets the next deadline (`deadline = now + W_r`). A mover that understates `now` by 120 seconds shortens its opponent's window by the same.
4. The challenge clock counts stated times too: each pause and resume can shift it by up to 120 seconds in favour of the sender.

Therefore `W_r` and `W_c` MUST be much larger than 120 seconds, and `W_r` MUST also cover a party's time to compute and land a move.
A claimant that proves its last step privately (`ProveStep`/`StepVerdict`) states the time its proof began and the verdict may land up to an hour later;
a challenger can still end the dispute first with a `Timeout` that lands earlier.
The module stamps its messages 5 seconds behind LEZ's clock (`CLOCK_MARGIN_MS`).

A header's timestamp is checked against the same time: it MUST be at most `FUTURE_TIME_LIMIT = 7,200` seconds after `now / second`
(Monero's two-hour limit), when the block is first claimed. It is not checked again at finalization.

### Initialization

`Initialize { checkpoint, now, pow }`, sent once by anyone, fixes the attestation for good.

1. The root MUST be empty (else the transaction panics: "already initialized").
2. If `pow` is `FraudProof(p)`: `p.machine` MUST equal the guest's step machine id, else `WrongMachine`;
`p` MUST pass validation (below), else `BadFraudProofParams`.
3. The checkpoint MUST hold at least 735 entries (`DIFFICULTY_BLOCKS_COUNT = 720 + 15`) with consecutive heights and strictly increasing cumulative difficulty,
every per-block difficulty MUST fit in 64 bits, and `max_fork_depth < 21,600` (`KEEP_HEADERS`); else `BadCheckpoint` or `DifficultyOverflow`.
4. The program writes: the head (tip = the last checkpoint block, `base` = its height, the stall history starting at `now`),
the `ENTRY` and `MAIN` records of the tip, the `MAIN_WINDOW` record from the last `735 + d` entries (or fewer if the checkpoint is shorter),
and a `SEED` record for each seed height supplied below the checkpoint and for each checkpoint block (except the last) whose height is a multiple of 2048.
5. The message's time window is `[now, now + 120 s)`.

**Parameter validation** (`FraudProofParams::validate`): `2 ≤ split ≤ 1024`, `challenge_window > 0`, `response_window > 0`, `burn_bps ≤ 10000`.
Nothing else is checked: in particular a stake or a bond of zero, a withdraw delay shorter than a dispute and windows shorter than the clock skew are all accepted.
A consumer MUST check the parameters it relies on (see [Consumers](#consumers)).

**The config** (`AttestationConfig`) is: the network (Mainnet 0, Testnet 1, Stagenet 2), the checkpoint reference (height, hash and cumulative difficulty of the last checkpoint block),
`max_fork_depth`, `retention` (always `KEEP_HEADERS = 21,600`), `pow` (`Unchecked`, or `FraudProof` with the eight parameters of [Parameters](#parameters)) and `second` (1000 for LEZ).

**The config hash** is `Keccak-256("Monero attestation config v1" ‖ borsh(config))`, with the fields in the order above.
The head stores it as the chain's attestation id. A consumer commits to it.
It covers the network, the last checkpoint block, the fork bound, the proof-of-work mode and every fraud-proof parameter including the step machine id.
It does not cover the earlier 734 or more checkpoint entries (timestamps and difficulties that fill the first difficulty window)
or the seed hashes supplied at `Initialize` (A5).

`Unchecked` mode takes headers with `Submit` and checks no proof of work. It is a devnet's mode;
a consumer MUST treat an `Unchecked` attestation as secured by nothing and refuse it outside a devnet.
The rest of this document concerns `FraudProof` mode, and says when a message exists in `Unchecked` mode only.

### Deployment and verification

The program has no administrator and no upgrade path. A deployment is the guest image, loaded by LEZ's program loader,
plus the `Initialize` that follows.
A consumer relying on an attestation MUST check, before sending it anything or trusting a read:

1. the program's **image id** equals the reviewed build's. The reproducible build of the release (the guest built in the pinned RISC Zero Docker image) gives it;
a local build's id depends on the machine and path and is not comparable;
2. the loader header's **immutable** flag is set (permanent once set);
3. the **config hash** is the one it committed to, and the parameters in the config are acceptable to it;
4. the **pow mode** is `FraudProof` (an `Unchecked` attestation is a devnet's).

A consumer program MUST fix the attestation program itself, with its config hash and network, and MUST NOT take the program from a message.
An attestation program's account is the only way a consumer names it; there is one attestation per deployment.

## Headers, Chain and Finality

### What a header claim must satisfy

A header enters the attestation through a header claim ([Claims](#claims)).
The program checks it as follows, in this order, when the block is first claimed
(`Attestation::claim_header` in `fraud.rs`; in `Unchecked` mode `Submit` makes checks 1, 3 and 4 to 7 and accepts a known block again without checks):

1. **Parse.** The header bytes MUST parse as a Monero block header with no bytes left (`MalformedHeader`).
The block hash is `Keccak-256(varint(|blob|) ‖ blob)` with `blob = header ‖ tx_root ‖ varint(tx_count)`, Monero's hash,
with Monero's one exception (block 202612).
The hashing blob that RandomX takes as input is `blob`. The transaction root and count are therefore covered by the block hash and by `R`.
2. **Not already final.** The block MUST NOT be in the chain (`AlreadyFinal`).
3. **Time and version** (only when the block is not yet pending): the timestamp MUST be at most `now / second + 7,200` seconds (`TimestampTooLate`),
and the hard fork version at least 12, the first RandomX version (`UnsupportedHardFork`).
4. **Parent.** The parent MUST be a final block or a pending block (`UnknownParent`).
If it is final, its branch's fork point MUST be at most `d` blocks below the tip (`ForkTooDeep`) and its difficulty window MUST be known (`InsufficientHistory`);
if it is pending, the fork bound is checked at finalization.
5. **Seed.** The seed hash `K` is the hash of the block at `seed_height(h)` on the block's own branch,
with `seed_height(h) = 0` for `h ≤ 2112` and `(h − 65) AND NOT 2047` otherwise (2048-block epochs, 64 blocks of lag). `UnknownSeed` if the branch does not hold it.
6. **Timestamp.** The timestamp MUST be at least the median of the previous 60 blocks' timestamps on the parent's branch;
the median of an even count is the mean of the two middle values rounded down (`TimestampTooEarly`).
7. **Difficulty.** The block's difficulty is Monero's rule over the parent branch's last 735 blocks
(`difficulty.rs`, a port of `next_difficulty` in monerod): take the oldest 720 of the 735 timestamps, sort them,
cut the lowest 60 and the highest 60, and let `time_span = max(1, last − first)` of the 600 that remain.
`total_work` is the difference of the cumulative difficulties of the chain's blocks at positions 659 and 60 of those 720.
The difficulty is `⌈total_work × 120 / time_span⌉`, 120 being the target block time in seconds.
Overflow of 128 bits, or of 64 bits when the difficulty is stored in a window, refuses the block (`DifficultyOverflow`).
The block's cumulative difficulty is its parent's plus its difficulty.
8. **Proof-of-work target.** The claimed `R`, read as a little-endian 256-bit integer, MUST satisfy `R × difficulty < 2^256` (`BadProofOfWork`). The program does not check that `R` is the RandomX hash.
9. **Parent claim.** If the parent block is pending, the header claim MUST name a pending header claim of that block (`BadParentClaim`).
If the parent is final, the named parent claim is ignored.
10. **Cache claim.** The named cache claim MUST exist, be pending or final, and be a cache claim whose key is `K` (`BadCacheClaim`).
11. **Relayer.** `steps ≥ 1` (`ZeroSteps`), the claimant MUST hold an active stake (`NotStaked`, `StakeSlashed`), and the claim id MUST be new (`ClaimExists`).

If the block is already pending (another claim made it so), checks 3 to 7 are not repeated: the entry computed then is reused.

A header whose checks pass is **not** in the chain. Its entry (height, cumulative difficulty) is kept in a `PENDING` record
with the difficulty window its children are checked against.
A consumer sees a pending block as `Unknown`.

### The chain

The chain holds final blocks only. Its tip, the confirmations it counts, the blocks it calls orphaned,
the fork bound, the retention and the stall history are exactly those of the final blocks.

- **Fork choice.** The main chain is the chain of final blocks with the greatest cumulative difficulty.
The tip moves to a block that extends it, or to a block on another branch whose cumulative difficulty is *strictly* greater than the tip's.
On equal cumulative difficulty the incumbent stays.
- **Reorganisation.** When a final block off the main chain becomes heavier than the tip, the main index is rewritten from the fork point to the new tip,
the displaced blocks become off-main blocks that keep their difficulty windows (their branch can grow back), and main-index entries above the new tip are removed (the new tip can be lower than the old).
- **Fork bound `d`.** A block can be added to the chain only if its branch starts, at the main-chain block it grows from, at most `d` blocks below the current tip:
`tip.height − fork_height ≤ d`.
This is checked when a header with a final parent is claimed and again when any header claim is finalized, against the tip at that time.
A reorganisation therefore replaces only blocks above a fork point at most `d` blocks below the tip at the time, and
a branch finalized now never displaces a block deeper than `d` below the current tip.
`d` is fixed at `Initialize`, and MUST be below 21,600.
Monero's deepest reorganisation so far was 18 blocks; the program's constant default is `DEFAULT_MAX_FORK_DEPTH = 50`
and the module's `initialize` default is 100.
- **Stale branches and pruning.** A branch that starts deeper than `d` can never join the chain. Its blocks stay until someone sends `Prune`:
anyone may delete final blocks that are off the main chain and whose branch's recorded fork height is more than `d` below the tip.
A hash already gone is skipped; any hash that is on the main chain, or on a branch within the bound, refuses the whole call (`NotPrunable`).
Each deleted block leaves a marker (hash, height) for good, so that it still reads as orphaned and not unknown.
- **Retention.** The main-chain height index and its entries keep `KEEP_HEADERS = 21,600` blocks (about 30 days) below and at the tip.
A block older than that reads as unknown. The seed blocks (heights that are multiples of 2048) are kept in `SEED` records.
- **What a block's status is** (`BlockStatus`): `Main` if it is in the chain on the main index; `Orphaned` if it is a final block off the main chain or a pruned block with a marker; `Unknown` otherwise (never seen, pending, or past retention).
- **Inclusion** (`verify_inclusion`): given a transaction hash and an `InclusionProof` (header, transaction count, transaction index, Merkle branch),
the program recomputes the transaction root, derives the block hash, and requires the block to be a final block on the main chain.
It returns the block hash, height, timestamp and `confirmations = tip.height − block.height + 1`.
It fails with `UnknownBlock` or `NotInMainChain`.

```mermaid
stateDiagram-v2
    [*] --> Unknown
    Unknown --> Pending : ClaimHeader of the block
    Pending --> Unknown : every claim of the block closed or dropped
    Pending --> Main : Finalize and the block extends or outweighs the main chain
    Pending --> Orphaned : Finalize and the block is on a lighter branch
    Orphaned --> Main : a branch through it becomes heavier than the tip
    Main --> Orphaned : a heavier branch is finalized
    Orphaned --> Pruned : Prune, branch deeper than the fork bound
    Pruned --> [*] : reads as Orphaned for good
    Main --> Unknown : more than 21600 blocks below the tip
```

States `Unknown`, `Main` and `Orphaned` are what a consumer reads.
`Pending` and `Pruned` are internal: a pending block reads as `Unknown`, a pruned block reads as `Orphaned`.

### Stall history

The head keeps a **stall history** for consumers whose deadlines wait for Monero evidence
and that must not run while nobody could have shown it.

- `advanced_at`: the time (clock units) at which the tip last advanced, or when the attestation started.
- `stalls`: up to 32 pairs `(caught_up_at, stalled_for)`.

When a finalization moves the tip from timestamp `before` to a later timestamp `after`, at message time `now`
(timestamps converted to clock units), `advanced_at := now`, and the tip is said to have been `stalled_for = now − before` behind.
If that is above zero, every stored pair with `stalled_for ≤` this one is dropped, the new pair is pushed, and the oldest pair is dropped if there are more than 32.
So the stalls are strictly decreasing in `stalled_for` from oldest to newest.
`caught_up_since(lag)` is the time of the newest pair with `stalled_for > lag`, or 0: when the tip last caught up after falling more than `lag` behind.

In `FraudProof` mode the tip advances at finalization, so in steady state `stalled_for` is about the challenge window,
plus the relaying delay, plus one block interval (the new tip block's timestamp is later than the previous tip's, and a header is claimed after it exists).
A consumer that reads `caught_up_since(lag)` therefore MUST use a `lag` larger than `W_c` plus the relayers' usual delay;
a smaller one would read a healthy attestation as always stalled.
A dispute holds the tip back and appears as a stall.

### Consumers

What a consumer may rely on, given A1 to A9 and that the claim it reads is final:

- **C1.** The block reported by `verify_inclusion` is a Monero block that links to the checkpoint through blocks that satisfied
parent link, timestamp rule, difficulty rule and transaction root, and whose RandomX proof of work was either not challenged for the whole challenge window
or upheld by a dispute. It is on the chain of greatest cumulative difficulty among the final blocks.
- **C2.** The transaction is a leaf of the block's transaction tree.
- **C3.** `confirmations` counts main-chain blocks from the block to the tip, inclusive. A block deeper than `d` below the tip cannot be displaced by a branch finalized at that time.
- **C4.** A block the program calls `Orphaned` was once final and is not on the main chain now.
- **C5.** The stall history reflects every advance of the tip.
- **C6.** Within one transaction, `Expect` makes the consumer's message fail unless the head and the claimed records are exactly as claimed (the consumer reads a consistent snapshot),
and `ExpectAtLeast` makes it fail unless the config hash is as given, the tip is at least `min_tip_height`, each listed `(height, hash)` is on the main chain, and each claimed record holds.
`ExpectAtLeast` cannot be used for a read of the clock, the stall history or the tip's hash.

What it MUST NOT rely on:

- That a transaction is valid, or that its miner transaction is: the attestation checks neither (A1).
- Freshness. A block is visible only after `W_c` plus the relaying delay; an undisputed claim lags by at least `W_c`, a disputed one by up to `(2r + 1) W_r` more (see [Disputes](#disputes)).
- Liveness. Nobody has to relay. A dispute, a missing relayer or a censoring sequencer stops the tip, and the stall history shows it.
- Finality beyond `d`: a branch that starts within `d` of the tip and outweighs it reorganises the chain, whether or not Monero's own chain did.
- The initializer's honesty for what the config hash does not cover (A5).

A consumer program MUST:

1. fix the attestation program, config hash and network itself, never from a message;
2. check the program image and immutability, the pow mode and the parameters ([Deployment](#deployment-and-verification)):
`S` and `B` large enough that a watcher is paid (see [Economics](#incentives-and-economics)), windows much larger than the clock skew,
a `lag` threshold above `W_c`;
3. require confirmations of its own choosing, and treat the stall history as pausing its deadlines;
4. read with `Expect` when its transaction lands within seconds, and with `ExpectAtLeast` when it is proven over minutes.

The evidence checks that a consumer applies to a transaction (payment proofs, key image proofs, message signatures, address parsing) are in `monero-evidence`.
They are consumer-side rules and are not part of this protocol.

## Claims

A **work claim** is a staked relayer's statement about a run of the RandomX step machine.
There are two kinds, both recorded as `WorkClaim { work, steps, claimant, clock, open, state }`.

| Kind | Says | Made once per | Carries |
| --- | --- | --- | --- |
| **Cache claim** | Running the cache part from seed key `key` for `steps` steps ends in the halted state that carries `commit = (cache Merkle root, programs hash)`. | seed epoch (2048 blocks) | the key, the commitments, `steps`, and the eight superscalar programs (about 31 KB), stored in a `PROGRAMS` record and checked against `commit.programs` |
| **Header claim** | Running the hash part for the block's hashing blob, starting from the cache claim's commitments, for `steps` steps ends in the halted state that carries `R`. | block, and per claimant | the block (header, tx root, count), `R`, `steps`, the cache claim id and, if the parent block is pending, the parent's header claim id |

- **Claim id.** `claim_id = Keccak-256("zXMR work claim v1" ‖ claimant ‖ borsh(work) ‖ steps as u64 little-endian)`.
A claim is identified by its claimant, its content and its step count.
A block or a seed may therefore have several claims, by several relayers or by one with different step counts, and a false claim never stands in the way of a true one.
A claim id that exists, or has ever been closed, MUST NOT be claimed again (`ClaimExists`).
Because the id is known beforehand, a header claim in a batch can name an earlier claim of the same batch as its parent.
- **Steps.** `steps` MUST be at least 1. A claim of more steps than the run takes is true, because a halted state steps to itself;
a claim of fewer steps than the run takes is false, as its claimed end root is not the root of the state after those steps.
The program does not check `steps` against anything but the dispute.
- **What is committed.** A header claim commits to the block by hash, so to its header, transaction root and count; to `R`; and, through the cache claim, to the cache the run starts from.
The starting step root of a header claim's dispute is computed by the program from the cache claim and the header, and the ending step root from `R`;
the claimant does not supply either.
- **What is not committed.** The program does not check that `R` is the RandomX hash of the block or that a cache claim's commitments are the true cache of its seed.
Only a dispute does, and only if a watcher starts one.

### Pending, final, rejected, stale

```mermaid
stateDiagram-v2
    [*] --> PendingRunning : ClaimCache or ClaimHeader, clock starts
    PendingRunning --> PendingPaused : Challenge, first dispute opens, clock pauses
    PendingPaused --> PendingPaused : another Challenge
    PendingPaused --> PendingRunning : last open dispute ends in the claimant's favour, clock resumes
    PendingRunning --> FinalCache : Finalize of a cache claim, window ran
    PendingRunning --> Done : Finalize of a header claim, block joins the chain
    PendingRunning --> Stale : Finalize finds the branch past the fork bound or pruned
    PendingPaused --> Rejected : a dispute is lost by the claimant
    PendingRunning --> Rejected : DropClaim, claimant slashed or a relied-on claim rejected
    PendingPaused --> Rejected : DropClaim
    PendingRunning --> Stale : DropClaim, a relied-on claim went stale
    FinalCache --> [*]
    Done --> [*]
    Rejected --> [*] : CLOSED record kept
    Stale --> [*] : CLOSED record kept
```

| Transition | Trigger (who) | Precondition | Effect |
| --- | --- | --- | --- |
| claim → pending, clock running | `ClaimCache`, `ClaimHeader(s)` (staked relayer) | [header checks](#what-a-header-claim-must-satisfy); active stake | claim record, index entry, `stake.pending += 1`; a header claim also `stake.claimed += 1` and creates or updates the `PENDING` block |
| running → paused | `Challenge` (anyone) | pending, counted time `< W_c`, no dispute of this challenger on it, not droppable | `open += 1`; if it was 0 the clock pauses (counted time so far is kept) |
| paused → running | `OneStep`, `StepVerdict`, `Timeout`, `Concede` that the claimant wins | `open` falls to 0 | the clock resumes from the message's time; it does not restart |
| pending → final (cache) | `Finalize` (anyone) | `open = 0`, counted time `≥ W_c`, claimant not slashed | `state = Final`, `stake.pending −= 1`, de-indexed; the record and its programs stay |
| pending → done (header) | `Finalize`, `FinalizeAll` (anyone) | as above, and the cache claim is final, and the parent block is in the chain | see [Finalizing](#finalizing); the claim record goes |
| pending → rejected | a dispute lost by the claimant; or `DropClaim` | see [Rejection and drops](#rejection-and-drops) | `CLOSED = Rejected`, claim record and its programs removed |
| pending → stale | `Finalize` that finds the block cannot join, or `DropClaim` of a claim relying on a stale one | see below | `CLOSED = Stale`; nothing is slashed |

The **challenge clock** counts time during which no dispute on the claim is open.
`counted(now) = elapsed + (now − running_since)` while running, `elapsed` while paused.
A claim can be challenged only while `counted < W_c` and finalized only when `counted ≥ W_c` and no dispute is open.
Several disputes may be open on one claim, one per challenger; the clock is paused while any is open.
This is so that nobody can block honest challengers by occupying a single dispute slot, and so that a challenger that loses on purpose cannot restart or consume the window.

### Finalizing

`Finalize { now, claim }` and `FinalizeAll { now, ids }` (in order, parents first; the batch is atomic and `EmptyBatch` if empty) take no signer. For each claim, in this order:

1. The claim MUST exist (`UnknownClaim`) and be pending (`AlreadyFinal`).
2. `open = 0` and `counted(now) ≥ W_c` (`NotFinalYet`).
3. The claimant's stake MUST NOT be slashed (`ClaimDroppable`): the claim is to be dropped.
4. A cache claim becomes final (outcome `Cache`).
5. A header claim: its cache claim MUST be final (`NotFinalYet` if pending, `BadCacheClaim` if gone); its pending block record MUST exist (`UnknownBlock`).
6. The block's parent is looked at:
   - the parent is in the chain: continue;
   - the parent was final when claimed (no parent claim named) and is no longer in the chain: the claim is **stale**;
   - the parent claim is still pending, or was rejected: refused with `NotFinalYet` (wait for it to finalize, or drop this claim);
   - the parent claim closed stale, or its block was final and has been pruned: the claim is **stale**.
7. If the block is not already in the chain and the claim is not stale, the block is **inserted as it was entered at claim time**,
without repeating the header checks (all of them are functions of the header and its ancestors, which the block hash fixes).
Only what can have changed is checked again: the parent is still in the chain with the entry the claim computed, and the branch is within the fork bound `d` of the tip now.
If that fails, the claim is stale.
The tip may move; if it does, the stall history is advanced.
8. A stale claim closes as `Stale`: nothing is slashed, and `stake.pending −= 1`.
Otherwise the claim record is removed, `stake.pending −= 1`, and the block's pending record is released.
If the block was already in the chain through another claim the outcome is `Already`, and the claimant's `finalized` count does not rise.
If this claim added the block, the claimant's `finalized` count rises by one, and the program emits the event `HeaderFinalized`
(selector the first 8 bytes of `SHA-256("monero_attestation::HeaderFinalized")`; data the borsh of `{ claim, block, height, relayer, acts_for }`).

A block that two relayers claimed becomes final once: the first claim to finalize adds it, the others close with nothing slashed.

**Stale claims.** A pending branch hangs from a final block within the fork bound.
If the chain moves on past the bound, or the final block it hangs from is pruned, before the branch is final, the branch can never join.
Its claims close stale when they are finalized (that is, after their windows) or dropped, and nobody is slashed: nobody was shown wrong.

### Rejection and drops

A claim is **rejected** when its claimant loses a dispute on it.
The loss slashes the claimant's whole stake ([Stakes](#relayer-stakes)).
A relayer's other pending claims are then **to be dropped**, one by one, by `DropClaim` from anyone: until dropped they stay in the claim table,
cannot be finalized (`ClaimDroppable`), cannot be challenged (`ClaimDroppable`),
and cannot be lost by a challenger's `Timeout` against the claimant (`ClaimDroppable`).
Their disputes close with the bond returned (`CloseDispute`) after the claim is dropped.

`DropClaim { claim }` is accepted for a pending claim (a final cache claim is `NotDroppable`) in these cases, and nothing is slashed for a dropped claim:

| The claim | Reason | It closes as |
| --- | --- | --- |
| any claim of a relayer whose stake status is `Slashed` | the relayer lost a dispute | `Rejected` |
| a header claim whose cache claim closed `Rejected` | its start state is false | `Rejected` |
| a header claim whose parent claim closed, while the parent block is not in the chain | its parent is gone | what the parent claim closed as (`Rejected` or `Stale`); `Stale` only if no dispute is open on it |

A rejected parent takes with it the claims built on it (unless their parent block became final through another claim);
a rejected cache claim takes every header claim that names it. A new claim can name neither a rejected claim (`BadCacheClaim`, `BadParentClaim`).
A relayer whose claim was dropped because of *another* relayer's rejected claim is not slashed.
Dropping proceeds one generation at a time, because a child can be dropped only after its parent's claim is closed.
Nothing in the protocol pays the sender of a `DropClaim`.

## The RandomX Step Machine

The step machine is RandomX in light mode, with Monero's parameters, as a deterministic sequence of small steps over a committed state.
It is `monero_randomx` (`no_std` Rust, software floating point with all four IEEE rounding modes so that every party computes the same bits as Monero's x86 code).
It is versioned, and its **machine id** is part of the config, so an attestation commits to the exact machine its disputes run.
The attestation refuses to run a dispute on any other machine (`WrongMachine`).

### Two parts

The hash a header's proof of work uses is `R = RandomX(K, H)`, where `K` is the seed hash and `H` the block's hashing blob.

1. **The cache part**, from `K` alone: Argon2d fills 256 MiB (262,144 blocks of 1 KiB, 3 passes, 1 lane, salt `RandomX\x03`),
then 8 SuperscalarHash programs are generated from `K`.
It takes exactly **786,440 steps**: 786,432 Argon2d blocks and 8 program generations.
One cache serves every header of a seed epoch.
2. **The hash part**, from the cache's commitments and `H`: `Hash512(H)` seeds an AES generator that fills a 2 MiB scratchpad (32,768 lines of 64 bytes, in 128 chunks of 256 lines);
then 8 programs of 256 instructions are each generated and run for 2048 iterations; each iteration reads one dataset item, which light mode computes from 8 cache lines and the superscalar programs;
`Hash512` of the registers seeds the next program; the scratchpad is fingerprinted by `AesHash1R` in 128 chunks; `Hash256` of the register file is `R`.
The number of steps is not fixed: a `CBRANCH` instruction can jump back and repeat instructions.
It is at least 4,227,345 and about 4.2 million. (The header in `crates/monero-randomx/tests/dispute.rs` takes 4,237,428: 4,204,387 VM instruction steps and 33,041 others.)

| Step kind | Work | Lines read / written |
| --- | --- | --- |
| `ArgonBlock` | one Argon2d block (blocks 0 and 1 from `H0`) | 48 / 16 |
| `Superscalar` | generate one SuperscalarHash program | 0 / 0 |
| `HashInput` | `Hash512(H)` | 0 / 0 |
| `FillScratchpad` | 256 lines of `AesGenerator1R` | 0 / 256 |
| `GenerateProgram` | one VM program and its configuration (`AesGenerator4R`) | 0 / 0 |
| `LoopStart` | loop steps 1 to 3 of the RandomX specification | 2 / 0 |
| `Instruction` | one VM instruction | 1 / 1 |
| `LoopEnd` | loop steps 5 to 13, with the dataset item from 8 cache lines | 8 / 2 |
| `ProgramEnd` | `Hash512` of the register file, between programs | 0 / 0 |
| `HashScratchpad` | 256 lines of `AesHash1R` | 256 / 0 |
| `Finalize` | the final rounds and `Hash256` | 0 / 0 |
| `Halted` | a halted state steps to itself | 0 / 0 |

The state of the machine is the *small state* (phase, counters, VM registers, rounding mode, `ip`, `ic`, generator states, the current program) and two memories of 64-byte lines:
the cache (4,194,304 lines) and the scratchpad (32,768 lines).
The superscalar programs are part of the state in the machine but are committed apart (below).

### Commitments

All commitments are 32 bytes.

- **Memory trees.** A region is committed by a binary Merkle tree of fixed depth, 22 for the cache and 15 for the scratchpad.
A leaf is SHA-256's compression function applied to the 64-byte line from the initial state `LEAF_IV`; an inner node is the compression of its two children from `NODE_IV`.
The two initial states are SHA-256's initial state compressed with a zero-padded block holding `"zXMR RandomX Merkle leaf v1"` and `"zXMR RandomX Merkle node v1"`.
There is no padding block, so each node costs one compression.
The roots of all-zero trees are constants.
- **Programs hash.** `h₀ = SHA-256("zXMR RandomX programs v1")`, `hᵢ₊₁ = SHA-256("zXMR RandomX programs v1" ‖ hᵢ ‖ borsh(programᵢ))`.
In the cache part it is the chain over the programs generated so far; in the hash part, the chain over the cache's eight.
- **State root of a running state.** `SHA-256("zXMR RandomX state v1" ‖ programs hash ‖ cache root ‖ scratchpad root ‖ borsh(small state))`.
- **Start roots**, computable by the program without memory work: `cache_start(K)` is the state root of the cache part's first state with both regions zero and no program;
`hash_start(commit, H)` is the state root of the hash part's first state over the claimed cache root and programs hash and a zero scratchpad.
- **Halted roots**, which carry only the result: `cache_end(root, programs) = SHA-256("zXMR RandomX cache end v1" ‖ root ‖ programs hash)`
and `hash_end(R) = SHA-256("zXMR RandomX hash end v1" ‖ R)`.
The last step of a run lands on exactly this root, and a halted root steps to itself.
- **Machine id.** `SHA-256("zXMR RandomX step machine v2" ‖ constants)`, the constants being the RandomX parameters used (Argon2d block and pass counts and salt,
cache accesses, superscalar latency, program size, iterations and count, region sizes and tree depths, line size, chunk sizes, maximum key length) and the two tree initial states, each as little-endian words.

### The one-step check

`step(root, witness, programs) → root'` is the only thing the program runs of RandomX.
The **witness** is, for a running state: the small state (without programs), the programs hash, the two region roots (which together MUST hash to `root`),
one opening per memory line the step touches in the order it first touches it (the line itself if it is first read, only its old leaf hash if it is first written),
and per region a Merkle multiproof of the touched lines.
For a halted state it is the result the halted root commits to.
The check refuses a witness that:

- does not decode (`Decode`), or does not hash to `root` (`WrongRoot`);
- carries a small state no run reaches or that carries its programs inline (`BadState`);
- has missing, left-over or wrongly typed openings (`BadOpenings`), or a multiproof that does not match its region's root (`BadProof`);
- for a loop end, is given programs that do not hash to the state's programs hash (`BadPrograms`).

Any refusal is the program's `BadWitness` and changes nothing.
Otherwise the step runs on the openings, the multiproof turns the old leaves into the old roots (which MUST be the committed ones) and the new leaves into the new roots, and the result is the new state root (or the halted root).
Addresses that depend on earlier reads (the Argon2d reference block, a dataset item's cache lines) come out of the step itself, so a witness names none.

A loop end is the only step that reads the superscalar programs.
A cache claim stores them in its `PROGRAMS` record, checked against `commit.programs` when the claim is made (they MUST decode as eight well-formed programs and hash to the commitment),
and the check of a loop end takes them from that record instead of the witness.
This costs one 31 KB write per seed epoch and shrinks a loop end's witness from about 40 KB to about 9.5 KB. A message that reads the record carries its value as a record claim, so a loop end's `OneStep` is still about 41.7 KB.

**Orders of magnitude** (measured by the project against LEZ v0.4.1's caps of 10 million cycles and about 1 MB per transaction, at a split of 16; see `docs/fraud-proofs.md`):
the costliest one-step is a hash chunk at about 2.5 million cycles and 34 KB, a loop end about 2.1 million cycles and 41.7 KB, an Argon2d block about 0.5 million cycles and 6.5 KB;
the other dispute messages are about 0.1 to 0.3 million cycles and 1 to 2.3 KB each.
Chunks of 256 lines were chosen so that the costliest step uses about a quarter of the cycle cap.
A claim's cost is in [Economics](#incentives-and-economics).

## Disputes

A dispute settles whether a claim's run really ends where the claim says, by narrowing the run to one step that the program re-executes.
It is a game between the claimant and one challenger; a claim may face several disputes at once, one per challenger.

### Opening

`Challenge { challenger, now, claim }` opens the dispute `(claim, challenger)` on a pending claim (see [Message reference](#message-reference)).
The challenger posts the bond `B`.
The disputed range starts as `[0, steps]`:

- the **agreed** root at step 0 is the start root the program computes itself (`cache_start(key)`, or `hash_start(cache commitments, hashing blob)`);
- the **disputed** root at step `steps` is the end root the claim names (`cache_end(commit)`, or `hash_end(R)`);
- the claimant is to move, with the deadline `now + W_r`.

Anyone may challenge any pending claim in its window. The program does not check that the claim is false, that the challenger is not the claimant,
or that it holds anything but the bond. A challenger MUST NOT challenge a claim it has not found false ([Watching](#watching-and-detection)): if the claimant proves its step, the bond is lost.

### Moves

Let the disputed range be `(lo, hi]`, with root `lo_root` at step `lo` (agreed) and `hi_root` at step `hi` (disputed), and `k` the config's split.
Let `n = hi − lo` and `parts = min(n, k)`. The split points are `p_j = lo + ⌊n · j / parts⌋` for `j = 0 … parts`.

| Move | By | When | Content | Effect |
| --- | --- | --- | --- | --- |
| `Bisect` | claimant | its turn, `n ≥ 2`, `now ≤ deadline` | the step roots at `p_1 … p_{parts−1}` (exactly `parts − 1` of them) | stored; turn passes to the challenger; `deadline = now + W_r` |
| `Choose` | challenger | its turn, `now ≤ deadline` | an index `i` in `[0, parts)` | the range becomes `(p_i, p_{i+1}]`; its start root is the claimant's root at `p_i` (the agreed root if `i = 0`), its end root the claimant's root at `p_{i+1}` (the disputed root if `i = parts − 1`); the roots are discarded; turn passes to the claimant; `deadline = now + W_r` |
| `OneStep` | claimant | its turn, `n = 1`, `now ≤ deadline` | a witness for the step from `lo_root` | the program runs the step ([The one-step check](#the-one-step-check)); the claimant wins if it gives `hi_root`, the challenger wins if it gives any other root; a witness that does not match is refused and changes nothing, so the claimant may send another before its deadline |
| `ProveStep` and `StepVerdict` | claimant | as `OneStep` | the same step checked off the root actor, see below | as `OneStep` |
| `Concede` | either party | at any time | none | the other party wins |
| `Timeout` | anyone | `now > deadline` | none | the party that was to move loses |
| `CloseDispute` | anyone | the claim is no longer pending (it closed by another dispute or a drop) | none | the bond is returned to the challenger |

The program does not check that the challenger's `Choose` picks the first part whose end the claimant got wrong, or that the claimant's roots are true:
a party that plays badly loses at the end.
Every move names its mover, who MUST sign as its actor.
A move by the wrong party, or out of turn, is `NotYourMove`; a move after its deadline is `DeadlinePassed`; a `Timeout` before the deadline is `DeadlineNotPassed`.
The deadline is inclusive: a move with `now = deadline` is in time, a `Timeout` needs `now > deadline`.
A `Timeout` that would give the challenger the win on a claim that is to be dropped (see [Rejection and drops](#rejection-and-drops)) is refused (`ClaimDroppable`):
the claimant may be unable to defend it, its cache claim's programs being gone. Drop the claim, then close the dispute.

```mermaid
stateDiagram-v2
    [*] --> ClaimantToMove : Challenge, bond posted
    ClaimantToMove --> ChallengerToMove : Bisect, n at least 2
    ChallengerToMove --> ClaimantToMove : Choose
    ClaimantToMove --> ClaimantWins : OneStep gives the claimed root, n is 1
    ClaimantToMove --> ChallengerWins : OneStep gives another root, n is 1
    ClaimantToMove --> ChallengerWins : Timeout, claimant missed its deadline
    ChallengerToMove --> ClaimantWins : Timeout, challenger missed its deadline
    ClaimantToMove --> ChallengerWins : Concede by the claimant
    ChallengerToMove --> ChallengerWins : Concede by the claimant
    ClaimantToMove --> ClaimantWins : Concede by the challenger
    ChallengerToMove --> ClaimantWins : Concede by the challenger
    ClaimantToMove --> Closed : CloseDispute, claim closed elsewhere
    ChallengerToMove --> Closed : CloseDispute, claim closed elsewhere
    ClaimantWins --> [*] : bond to the claimant, claim goes on
    ChallengerWins --> [*] : claim rejected, stake slashed
    Closed --> [*] : bond back to the challenger
```

### Outcomes

- **The claimant wins.** The challenger's bond `B` is paid to the claimant. The dispute record is removed, `open −= 1`,
and if no dispute is left open the claim's clock resumes from the message's time, not from zero. The claim stays pending.
- **The challenger wins.** The claim is **rejected** and removed (`CLOSED = Rejected`); the claimant's stake is slashed ([Stakes](#relayer-stakes));
the challenger is paid its bond back plus `S − burnt`; `burnt = ⌊S · burn_bps / 10000⌋` goes to the burn sink ([Value flows](#value-flows)).
Other disputes open on the same claim stay in the table; their challengers MUST send `CloseDispute` (anyone may) to take their bonds back.
Other pending claims of the relayer are to be dropped.
- **The claim closes without this dispute ending** (another dispute was won against it, or it was dropped, or it went stale). Anyone sends `CloseDispute`, and the bond returns to the challenger.

### Rounds and duration

Each `Bisect` and its `Choose` are one round. The number of rounds `r` to reduce `n` to 1 is the number of times `n ← ⌈n / k⌉` is applied until `n ≤ 1`.
At the split `k = 16`: a cache claim (786,440 steps) takes 5 rounds, a hash claim (about 4.24 million steps) 6.
At `k = 2`: 20 and 23.
A dispute makes `2r + 1` moves (`r` bisections, `r` choices, one step), each with a deadline `W_r` after the previous move,
so a dispute lasts at most `(2r + 1) · W_r`, which is 13 response windows for a hash at `k = 16`.
A challenger that does not want to end the dispute can take the whole deadline at each of its `r` moves; a claimant that responds at once cannot shorten that.
During the dispute the claim's challenge window is paused, so the claim and every header that waits on it are held back for that long.
A larger split gives fewer rounds and larger moves: a move carries `k − 1` step roots of 32 bytes, at most `1023` of them (about 32 KB).

### Soundness

Let `true_root(i)` be the root of the true state of the run after `i` steps. A claim is **true** if its run halts within `steps` steps with the claimed result (so `true_root(steps)` is the claimed end root);
it is **false** otherwise.
For a false claim, an honest challenger keeps the invariant `true_root(lo) = lo_root` and `true_root(hi) ≠ hi_root`.
It holds at the start, since the start root is computed by the program and the end root is the claim's.
After a `Bisect`, the challenger compares the claimant's roots with its own run and chooses the first part whose end root is not the true one. One exists, because `hi_root` is false.
At `n = 1` the claimant must give a witness that the program accepts for the step from `lo_root`; the step is a deterministic function of the committed state,
so the only accepted result is `true_root(hi) ≠ hi_root`, unless a Merkle commitment is broken (A8, A6). The challenger wins.
For a true claim an honest claimant answers with true roots, every part the challenger can choose has true roots at both ends, and the one step gives `hi_root`. The claimant wins.
So a dispute is won by the party that is right, if each makes every move in time (A2, A3).

### The private one-step

A claimant that can prove may check its last step off the root actor, so that the witness never reaches the chain
and the step's cycles are the prover's rather than the sequencer's.

1. `ProveStep { caller, now, dispute, from, witness, programs, claims }` is sent to an actor of this program other than the root,
normally the caller's own private actor in a privacy-preserving transaction. That actor runs the one-step check (`StepVerdict::check`) of `witness` from `from`;
for a loop end it is given the cache claim's `(commitments, programs)` and checks them first.
A refused step halts: no verdict, so no proof.
2. The actor sends the root `StepVerdict { caller, now, dispute, verdict, claims }` with `verdict = (machine id, from, to, cache commitments if programs were used)`, lending the caller's grant.
3. The root accepts it only from an actor of this program other than the root (it takes a verdict from no author of a transaction),
checks that the caller signed, and then, as `OneStep` would: the verdict's machine MUST be the config's (`WrongMachine`);
it is the claimant's move and in time at the stated `now` (`NotYourMove`, `DeadlinePassed`); the range is one step (`BadMove`);
`verdict.from` MUST be the dispute's `lo_root` (`StaleStep`: the dispute moved since); if programs were used their commitments MUST be those of the claim's cache claim (`BadPrograms`).
The winner is decided by whether `verdict.to = hi_root`.

The transaction is valid in blocks stamped in `[now, now + 3,600,000 ms)`, because proving takes minutes.
So the claimant can state the time its proof began and the verdict can land up to an hour after the deadline that applies to that time;
a `Timeout` that lands first still ends the dispute.
The verdict carries record claims, among them the claim and the dispute records, so any message that changes them in the meantime, such as another challenger's `Challenge` on the same claim,
invalidates the verdict and the claimant has to prove again. A form that avoids this is not specified yet (see [Future Work](#future-work)).
`W_r` therefore MUST leave room for the proof, its landing, and one retry, if claimants are expected to use this path.

## Relayer Stakes

To make work claims, an account holds a **stake**: the config's `S`, deposited in the vault.
One stake covers all of the relayer's claims at once, however many are pending (a relayer has a claim pending for every header of the last challenge window).
It is slashed whole at the first lost dispute.

```mermaid
stateDiagram-v2
    [*] --> Active : Stake, S deposited
    Active --> Leaving : Unstake
    Leaving --> [*] : Withdraw, delay passed and no claim pending, S paid back
    Active --> Slashed : a dispute on any of its claims is lost
    Leaving --> Slashed : a dispute on any of its claims is lost
    Slashed --> Slashed : record stays, the account can never stake again
```

| Message | By | Preconditions | Effect |
| --- | --- | --- | --- |
| `Stake` | the relayer, signing | no stake record (`StakeExists` also if slashed or leaving) | record `Active` with amount `S` (the config's value now); `S` moves from the relayer's native balance to the vault |
| `Unstake` | the relayer, signing | status `Active` (`NotStaked` if none or leaving, `StakeSlashed`) | status `Leaving { since = now }`; no new claims; claims already pending go on |
| `Withdraw` | anyone | status `Leaving`, `now ≥ since + D_w` and `pending = 0` (`StakeLocked` otherwise, `StakeSlashed` if slashed, `NotStaked` if none) | the record is removed, with its counts; `amount` is paid to the relayer; the relayer may stake again |
| `SetActsFor` | the relayer, signing | a record that is not `Slashed` | stores an opaque account, `acts_for`, or none |
| slashing | a dispute lost | | `amount := 0`, status `Slashed`; see [Value flows](#value-flows) |

- **What the stake pays for.** A relayer that is caught lying, or that misses a response deadline in a dispute, loses the whole stake and every pending claim is dropped.
A relayer that is *wrongly* challenged and answers in time loses nothing and takes the challenger's bond.
A relayer that is wrongly challenged and misses a deadline loses the stake like a liar: an honest relayer MUST stay online (A3).
- **Why a stake and not a bond per claim.** A relayer has about 180 claims pending at once with a six-hour window (one header every two minutes); a bond per claim would lock 180 bonds.
A stake is slashed whole on the first lie.
- **Why part of it is burnt.** A relayer about to be caught could challenge its own claim from another account and take its stake back.
A burnt share makes a caught lie cost at least that share.
- **Withdraw conditions.** The record is `Leaving`, `D_w` has passed since the stated unstake time, and no claim of the relayer is pending (finalized, rejected, dropped or stale).
Once nothing of it is pending nothing can be disputed, so its stake is no longer at risk.
`D_w` is a config value that the program does not bound; it SHOULD exceed `W_c` plus the longest dispute `(2r + 1) · W_r`.
- **Counts.** The stake record counts the header claims made (`claimed`) and those whose finalizing added their block (`finalized`), until it is withdrawn.
`acts_for` names the account the relayer says it relays for; the attestation does not interpret it.
A consumer that links relayers to its own records MUST require that both sides name each other.

## Challenger Bonds

A challenger posts the bond `B` (the config's `challenger_bond`) when it challenges. The bond is held in the vault until its dispute ends.

| Outcome of the dispute | Bond |
| --- | --- |
| the challenger wins (the claimant is slashed, or loses by timeout or concession) | returned to the challenger, plus `S − burnt` |
| the claimant wins (the one step gives the claimed root, the challenger misses a deadline, or the challenger concedes) | paid to the claimant |
| the claim closes first by another dispute, a drop or going stale | returned to the challenger by `CloseDispute` |

The bond is sized so that a claimant who is challenged wrongly recovers the cost of its defence with a margin ([Economics](#incentives-and-economics)).
It is not a per-claim bond for the claimant, and a challenger needs no stake.
A bond is locked for about `(2r + 1) · W_r` at most, or less if the claim closes first.

## Value Flows

All amounts are native-token base units (`u128`). Every stake and every bond is held in the vault, the native balance of the root actor.
The program moves value in six ways, and only these:

| # | Message | From | To | Amount |
| --- | --- | --- | --- | --- |
| V1 | `Stake` | relayer's native balance | vault | `S` |
| V2 | `Challenge` | challenger's native balance | vault | `B` |
| V3 | `Withdraw` | vault | the relayer | the stake record's `amount` (`S`) |
| V4 | a dispute the claimant wins (`OneStep`, `StepVerdict`, `Timeout`, `Concede`) | vault | the claimant | the dispute's `bond` (`B`) |
| V5 | a dispute the challenger wins (same messages) | vault | the challenger | `B + (S − burnt)` |
| | | vault | burn sink | `burnt = ⌊S · burn_bps / 10000⌋` |
| V6 | `CloseDispute` | vault | the challenger | the dispute's `bond` (`B`) |

- **Formulas.** With `S` the slashed stake's `amount` and `b = burn_bps / 10000`: `burnt = ⌊S · b⌋`, computed as `⌊S / 10000⌋ · burn_bps + ⌊(S mod 10000) · burn_bps / 10000⌋`, which equals `⌊S · burn_bps / 10000⌋` without overflow.
The challenger's share `S − burnt = ⌈S · (1 − b)⌉` is the larger side: rounding goes to the challenger.
`burn_bps = 0` burns nothing; `burn_bps = 10000` burns everything and pays the challenger only its bond back.
- **Slashing is the whole stake.** The slashed `amount` is the stake record's, which is the config's `S` at the time of staking. The record's amount then becomes 0 and its status `Slashed`.
A dispute won against a claim of an already slashed relayer therefore pays the challenger its bond back and nothing else.
- **Conservation.** Each message pays out exactly what the records it consumes held: V5 pays `B + S`, the dispute's bond and the stake's amount, in two transfers.
Payouts of zero are not made.
No amount is created: the vault holds what was deposited by V1 and V2 and not yet paid by V3 to V6.
- **Burn.** LEZ has no burn. The burnt share is transferred to the burn sink, the native balance of the program's PDA with seed `"burn"`.
The program never sends the native token program a message under that seed and no key exists for a PDA,
so nothing can ever move those funds: they are out of supply, as LEZ's own sequencer stake is slashed into a sink nothing debits.
- **Fees.** LEZ fees (execution gas times the execution base fee, bytes times the storage base fee, a tip) are paid by each transaction's sender to LEZ, not through the program.
A transaction the program refuses pays the cycles it ran.
- **No other flow.** The protocol pays nothing to relayers for relaying, nothing for finalizing, dropping or pruning, and takes no fee.

## Watching and Detection

The off-chain half of the protocol. The program verifies no proof of work: whether a false claim is caught depends on what the participants below do.
The reference implementation is `monero_attestation_module` (`autoRelay`, `autoDefend`, `autoWatch`); this section states what a participant MUST do to keep the guarantees, not that module's calls.

### The relayer

A relayer that claims headers MUST:

1. **Stake first.** `Stake` moves `S` out of the account. An account that signs on its own, as an automated relayer does, is a hot wallet that holds the stake at risk.
2. **Claim only what it has computed.** For each header it recomputes `R` and the step count with the step machine, from the true cache of the header's seed, and claims exactly those.
It SHOULD take the header from a Monero node it trusts and claim only blocks on that node's best chain.
3. **Claim the cache first.** A header claim names a cache claim for its seed. A relayer that has none makes one (`ClaimCache`) before the first header of the seed epoch.
It MAY name another relayer's cache claim after checking its commitments against its own computation.
4. **Order batches parent first**, naming the parent's claim for a parent that is pending.
A relayer SHOULD build only on its own claims, or on claims it has checked (one RandomX hash each). If a parent claim it built on is rejected, its claim is dropped, not slashed, but its stake stays locked until the drop.
5. **Finalize.** Once a claim's window has run, `Finalize` or `FinalizeAll` (anyone may send it; the relayer's stake stays pending until then).
6. **Answer every dispute within `W_r` of the previous move.** `Bisect` with the roots of its own run, then `OneStep` with the witness of the step.
A move missed past its deadline loses the dispute and the whole stake, whether or not the claim was true.
A relayer MUST therefore either make these moves automatically (the module's `autoDefend`, which is off by default) or have a person who answers each move in time.
It MUST keep a native balance for fees and keep the records of its claims across restarts (a run is rebuilt from the claim in seconds for a hash).
7. **State `now` honestly** (close to LEZ's clock; the module states it 5 seconds behind) and re-read and resend when a record changed under a message.

### The watcher

A watcher is an off-chain process with a Monero node and the step machine. To keep A2 it MUST, for every claim, from the claim's creation to its finalization:

1. **Scan the pending claims.** The `CLAIMS_AT` index gives them: the slot `u64::MAX` for cache claims and, for header claims, every height from `max(base, tip.height − d)` up to the first empty slot above the tip.
A pending claim below that range cannot join the chain.
2. **Recompute.** For a cache claim, build the cache of its key (about 2 seconds and 256 MiB on a desktop) and compare commitments and step count.
For a header claim, take the block's hashing blob from its `PENDING` record, the seed from the record, the commitments from its cache claim, and compute `R` and the step count (about 1 second).
3. **Give each pending claim one verdict**, from the first that applies:

| Verdict (reason) | When | Provable on LEZ | Action |
| --- | --- | --- | --- |
| `invalid_cache` | a cache claim whose commitments (root, programs hash) are not the true cache's, or whose step count is below the true run's | yes | challengeable |
| `forged_cache` | a header claim whose cache claim's commitments are not the true cache's for the block's seed | yes, by challenging the cache claim | challenge the **cache claim**; its rejection drops the header claim |
| `invalid_pow` | a header claim whose `R` is not the true RandomX hash of the block, or whose step count is below the true run's | yes | challengeable |
| `not_on_main_chain` | the proof of work is true but the block is not the node's block at its height: an orphan or a private fork | **no** | not challengeable |
| (none) | none of the above | | nothing |

A claim of more steps than the true run is true. A verdict about the node's chain is re-checked as the node's chain grows; the others do not change.

4. **`not_on_main_chain` is not a fraud a proof can show.** A fraud proof shows only that a run does not end where it is said to.
A valid block on a fork has a true proof of work: a dispute on it would be won by the claimant and cost the bond.
The attestation's answer is its fork choice, not a dispute: a valid fork block can become final, but only on a fork; the fork joins the main chain only if its cumulative difficulty is strictly greater,
and only if it starts within `d` blocks below the tip. Honest relayers claim the true chain, whose blocks become final in the same time.
A deeper private chain with real work is the limit of the trust assumption (A1, and `d`), as for any light client.
A watcher reports such a block to the people who rely on the attestation and MUST NOT challenge it.
5. **Challenging is a person's decision.** Detection is automatic. A challenge posts a bond and commits its sender to every move of the dispute,
so a watcher MUST NOT send `Challenge` without a person's decision for that claim, and it MUST refuse to challenge a claim it finds true.
Once a person has challenged, the watcher plays every round: `Choose` from its own run (the first part where the claimant's root differs from its own),
`Timeout` when the claimant misses a deadline, `CloseDispute` for the bond when the claim closed first.
It MUST do so before each deadline, automatically (the module's `autoDefend`, off by default) or by a person's action on each move.
A move missed past its deadline forfeits the bond.
6. **Be in time.** A challenge MUST land while the claim's counted time is below `W_c`. The time budget is detection time, plus a person's decision, plus the inclusion latency.
`W_c` MUST be sized against it ([Security Considerations](#security-considerations)).
7. **Hold the funds**: `B` for each claim it may challenge at once, and the fees for each move.

### What anyone may do

`Finalize`, `FinalizeAll`, `Timeout`, `CloseDispute`, `DropClaim`, `Withdraw` and `Prune` are open to anyone.
Nothing pays for them. A relayer finalizes its own claims; a challenger times out and closes its own disputes; dropping the claims of a slashed relayer is a public good that costs fees.

## Message Reference

27 messages, `AttestationMessage`, tags 0 to 26. All are sent to the root actor except `Apply`, `Check`, `AdmitBurnSink` (sent by the root), `ProveStep` (sent to a non-root actor) and a forwarded `Initialize`.
**Common checks**, which every message in this section passes before its own checks and which are not repeated:
the root is initialized (except `Initialize`); record claims are in strictly increasing key order and each claimed record holds the claimed value (a violation panics);
a message with a signer has a grant from `(signer, program)`; a message with a time window is in a block in the window ([Time](#time)).
"Fraud mode" means the config's pow is `FraudProof` (else `WrongPowMode`).
Refusals are the names of `monero_lightclient::Error`; the exit code is `1 +` the variant's index.

| Tag | Message | Sender | Signer | Window | Mode | Moves value |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | `Initialize` | anyone, once | none | 120 s | both | no |
| 1 | `Submit` | anyone | none | 120 s | Unchecked | no |
| 2 | `Prune` | anyone | none | none | both | no |
| 3 | `Expect` | anyone (a consumer) | none | none | both | no |
| 4 | `Apply` | the root | none | none | internal | no |
| 5 | `Check` | the root | none | none | internal | no |
| 6 | `Stake` | relayer | relayer + its native actor | 120 s | fraud | V1 |
| 7 | `Unstake` | relayer | relayer | 120 s | fraud | no |
| 8 | `Withdraw` | anyone | none | 120 s | fraud | V3 |
| 9 | `ClaimCache` | relayer | claimant | 120 s | fraud | no |
| 10 | `ClaimHeader` | relayer | claimant | 120 s | fraud | no |
| 11 | `Challenge` | challenger | challenger + its native actor | 120 s | fraud | V2 |
| 12 | `Bisect` | claimant | caller | 120 s | fraud | no |
| 13 | `Choose` | challenger | caller | 120 s | fraud | no |
| 14 | `OneStep` | claimant | caller | 120 s | fraud | V4 or V5 |
| 15 | `Concede` | either party | caller | 120 s | fraud | V4 or V5 |
| 16 | `Timeout` | anyone | none | 120 s | fraud | V4 or V5 |
| 17 | `CloseDispute` | anyone | none | none | fraud | V6 |
| 18 | `Finalize` | anyone | none | 120 s | fraud | no |
| 19 | `DropClaim` | anyone | none | none | fraud | no |
| 20 | `ProveStep` | claimant | caller (private actor) | none | fraud | no |
| 21 | `StepVerdict` | an actor of this program other than the root | caller (grant lent) | 3600 s | fraud | V4 or V5 |
| 22 | `SetActsFor` | relayer | relayer | none | fraud | no |
| 23 | `ClaimHeaders` | relayer | claimant | 120 s | fraud | no |
| 24 | `FinalizeAll` | anyone | none | 120 s | fraud | no |
| 25 | `ExpectAtLeast` | anyone (a consumer) | none | none | both | no |
| 26 | `AdmitBurnSink` | the root | none | none | internal | no |

#### `Initialize` (0)
Fields: `checkpoint` (borsh `Checkpoint`: entries, seeds, `max_fork_depth`, network), `now`, `pow`.
Checks, effects: see [Initialization](#initialization). Sent to a non-root actor of the program, it is forwarded to the root under the root's seed.
Refusals: `WrongMachine`, `BadFraudProofParams`, `BadCheckpoint`, `DifficultyOverflow`; a second `Initialize` panics.

#### `Submit` (1), `Unchecked` mode
Fields: `now`, `header`, `tx_root`, `tx_count`, `claims`. Adds a header directly to the chain, with the header checks 1, 3 to 7 and no proof of work.
A known block is accepted again without checks. Stall history advances if the tip moves. Refusal `WrongPowMode` in fraud mode.

#### `Prune` (2)
Fields: `blocks`, `claims`. See [Headers, Chain and Finality](#the-chain): deletes final blocks off the main chain whose branch is deeper than `d`, leaving markers.
Refusal `NotPrunable` fails the whole call.

#### `Expect` (3) and `ExpectAtLeast` (25)
Fields: `Expect { root, claims }`; `ExpectAtLeast { config, min_tip_height, main, claims }`.
Sent by a consumer program to the root in the consumer's own transaction. They change nothing.
`Expect`: the root's bytes MUST equal `root` exactly (else panic), then each claimed record is sent a `Check`.
`ExpectAtLeast`: the config hash MUST equal `config` (else panic); the tip height MUST be at least `min_tip_height` (`TipTooLow`);
each `(height, hash)` of `main` MUST satisfy `base ≤ height ≤ tip` (`NotInMainChain`) and the main-index record at `height` is checked to hold `hash`;
the claims MUST be in order and not contradict the main-index checks (else panic).

#### `Apply` (4), `Check` (5), `AdmitBurnSink` (26): internal
`Apply { key, expect, write }` and `Check { key, value }` are sent by the root to a record; the record accepts them only from the root, with its seed named,
and checks that it holds `expect` (resp. `value`) before it keeps, replaces or deletes its value (`Apply`) or does nothing (`Check`).
`AdmitBurnSink` is sent by the root to the burn sink's actor under the sink's seed, keeps its empty state, and makes its account exist so a burn needs no account evidence.

#### `Stake` (6), `Unstake` (7), `Withdraw` (8), `SetActsFor` (22)
See [Relayer Stakes](#relayer-stakes). Fields: `{ relayer, now, claims }` (`Stake`, `Unstake`, `Withdraw`); `{ relayer, acts_for, claims }` (`SetActsFor`).
`Stake` also sends the native transfer of `S` to the vault, on the relayer's native-balance grant.
`Withdraw` sends the payout of V3 to the relayer's native balance (declared by the transaction).
Refusals: `StakeExists`, `NotStaked`, `StakeSlashed`, `StakeLocked`.

#### `ClaimCache` (9)
Fields: `{ claimant, now, work: { key, commit: { root, programs }, steps }, programs, claims }`. Sender: a relayer with an active stake.
Checks in order: fraud mode; the machine is the config's (`WrongMachine`); the programs decode, are well formed and hash to `commit.programs` (`BadPrograms`);
`steps ≥ 1` (`ZeroSteps`); the claimant's stake is active (`NotStaked`, `StakeSlashed`); the claim id is new (`ClaimExists`).
Effects: the claim record (pending, clock running from `now`), the `PROGRAMS` record, the `CLAIMS_AT[u64::MAX]` index entry, `stake.pending += 1`.
The `key` is not checked against any chain state at this time: a header claim checks it against its seed.

#### `ClaimHeader` (10), `ClaimHeaders` (23)
Fields: `{ claimant, now, header, tx_root, tx_count, work: { r, steps, cache, parent }, claims }`;
`{ claimant, now, headers: [{ header, tx_root, tx_count, work }], claims }`.
Checks in order: the signer; [the header checks](#what-a-header-claim-must-satisfy) 1 to 11.
`ClaimHeaders` makes the same claims in turn, as one atomic message: `EmptyBatch` if empty, and refused whole if any is refused.
A header may name an earlier claim of the batch as its parent.
Effects: the claim record, `PENDING` and `PENDING_WINDOW` records (for a new block), `CLAIMS_AT[height]`, `stake.pending += 1` and `stake.claimed += 1` per claim.

#### `Challenge` (11)
Fields: `{ challenger, now, claim, claims }`. Checks in order: the machine is the config's; the claim exists (`UnknownClaim`); it is pending and `counted(now) < W_c` (`ChallengeWindowClosed`);
this challenger has no dispute on it (`DisputeExists`); the claim is not to be dropped (`ClaimDroppable`); for a header claim, its cache claim exists (`BadCacheClaim`) and its block is pending (`UnknownBlock`).
Effects: the dispute record ([Opening](#opening)); `open += 1`, clock paused if it was 0; the challenger is added to the claim's `CHALLENGERS`; V2.

#### `Bisect` (12), `Choose` (13)
Fields: `{ caller, now, dispute, roots, claims }`; `{ caller, now, dispute, index, claims }`. See [Moves](#moves).
Checks in order: the dispute exists (`UnknownDispute`); its claim exists (`UnknownClaim`); it is this party's turn and the caller is this party (`NotYourMove`); `now ≤ deadline` (`DeadlinePassed`);
`Bisect`: `n ≥ 2` and exactly `parts − 1` roots; `Choose`: `index < parts` (`BadMove`).

#### `OneStep` (14), `StepVerdict` (21), `ProveStep` (20)
`OneStep { caller, now, dispute, witness, claims }`. Checks: as `Bisect` up to `DeadlinePassed`; `n = 1` (`BadMove`);
the witness verifies against `lo_root`, with the programs of the claim's cache claim for a hash claim (`BadWitness`: refused, nothing changes).
Effect: the dispute is resolved by whether the step gives `hi_root`: V4 or V5.
`StepVerdict`, `ProveStep`: see [The private one-step](#the-private-one-step). `ProveStep` is sent to a non-root actor and changes no record of its own.

#### `Concede` (15)
Fields: `{ caller, now, dispute, claims }`. The dispute and its claim MUST exist; the caller MUST be the challenger (the claimant wins) or the claimant (the challenger wins), else `NotYourMove`.
No turn or time check. V4 or V5.

#### `Timeout` (16)
Fields: `{ now, dispute, claims }`. The dispute and its claim MUST exist; `now > deadline` (`DeadlineNotPassed`).
If the party that did not move was the claimant and its claim is to be dropped, `ClaimDroppable`. V4 or V5.

#### `CloseDispute` (17)
Fields: `{ dispute, claims }`. The dispute MUST exist (`UnknownDispute`) and its claim MUST no longer be in the claim table (`DisputeLive`). The record and the `CHALLENGERS` entry are removed; V6.

#### `Finalize` (18), `FinalizeAll` (24)
Fields: `{ now, claim, claims }`; `{ now, ids, claims }`. See [Finalizing](#finalizing). `FinalizeAll` is atomic and `EmptyBatch` if empty.
Emits `HeaderFinalized` for each block added.

#### `DropClaim` (19)
Fields: `{ claim, claims }`. See [Rejection and drops](#rejection-and-drops). Refusals: `UnknownClaim`, `NotDroppable`.

## Incentives and Economics

Amounts are in the unit fees are charged in (a "fee unit"; the project measures fees as `8 × (cycles + bytes)` at LEZ's floor base fee, and scales by `f`, the multiple of the floor an attacker could drive the base fees to).
The cost figures are the project's measurements on LEZ v0.4.1's state machine and sequencer, at a split of 16
(`docs/fraud-proofs.md`, `README.md` "Relaying costs"; v0.2.0 and v0.3.0 releases).
They are inputs to sizing, not protocol values.

### Who pays and who earns

| Party | Pays | Earns |
| --- | --- | --- |
| Relayer | the stake `S` (locked while it relays and until `D_w` after unstaking and no claim is pending); fees of its claims and finalizations; fees and CPU to defend | nothing from the protocol: no relaying reward, no fee share. Takes the challenger's bond `B` when it wins a dispute |
| Watcher (not challenging) | a Monero node, CPU (about 1 second per header, about 2 seconds per cache), funds held for bonds | nothing |
| Challenger | the bond `B` (locked up to about `(2r + 1) W_r`); fees of its challenge and moves | on a win: `B` back, plus `S − burnt` (about `S · (1 − b)`) |
| Anyone finalizing, dropping, closing, pruning | fees | nothing |
| Consumer | nothing to the program; it MAY fund relayers outside the protocol | the verified evidence |

### What honest relaying costs

At the floor fee, a header claim costs about 6.5 million and its finalization about 7.3 million fee units, 13.8 million in all (measured at v0.2.0; the indexes added at v0.3.0 add about 7%).
In batches of 8 (`ClaimHeaders`, `FinalizeAll`) it is about 5.5 million per header (about 5.9 million at v0.3.0), at the price of up to the batch's span (about 15 minutes) more latency.
A header every two minutes is 720 a day: about 9.9 billion a day singly, 3.9 to 4.3 billion in batches of 8, and about 28 billion per 2048-block seed epoch singly.
A cache claim with its programs costs about 10.3 million, once per seed epoch, plus 0.77 million to finalize it: about 0.03% of the epoch's headers.
Add the cost of capital on `S` for as long as it is staked.
The protocol pays the relayer nothing; relayers are expected to be parties that need the headers themselves (a consumer's operators and curators).
The relayer also carries the risk of losing `S`: it loses it on its first lost dispute, and an honest relayer loses it if it misses one deadline of a wrongful dispute (see below).

### What a lie costs

A relayer that makes a false claim and is caught loses `S` and the claim's work; one lost dispute also rejects all its pending claims.
- By an independent challenger: the relayer loses `S` (the challenger receives `S − burnt` and burns `burnt`), plus its fees.
- By a challenger it controls (it challenges its own claim from another account to take its stake back): it recovers `S − burnt` and the bond, and loses `burnt = ⌊S · b⌋` plus fees. A caught lie therefore costs at least `S · b`. If `b = 0`, a self-challenge costs fees only.
- Not caught (no honest watcher in the window): nothing. The stake does not bound the harm of an uncaught lie; the consumer's exposure does.
- A relayer's loss is at most one stake however many claims were false: one stake covers all pending claims.

### What a wrongful challenge costs

A challenger that challenges a true claim loses the bond `B` to the claimant if the claimant proves its step, if the challenger concedes, or if it misses a deadline,
and pays its own fees, about 8 million (the challenge and 6 choices at a split of 16, measured).
The claimant pays about 26 million to defend at that split (6 bisections, about 5.5 million, and one `OneStep` of up to 20 million), or about 16 million if it proves its last step privately,
and receives `B`.

### Sizing the stake and the bond

Let `C_ch` be a challenger's cost of a won dispute and `C_cl` a claimant's cost of a defence, `m` a margin, `f` the fee ceiling multiple.

- **Stake:** a watcher that wins should recover its fees with a profit. `S · (1 − b) ≥ (1 + m) · C_ch · f`.
With `b = ½`, `m = 1`, `f = 100`, `C_ch ≈ 8·10⁶`: `S ≳ 3.2·10⁹` fee units.
- **Bond:** a wrongly challenged claimant should recover its defence with a profit. `B ≥ (1 + m) · C_cl · f`.
With `C_cl ≈ 26·10⁶` (public one-step): `B ≳ 5.2·10⁹`; with `C_cl ≈ 16·10⁶` (private one-step, if the claimants can prove it): `B ≳ 3.2·10⁹`.
Sizing on the private cost assumes that claimants can prove, that a griefer cannot make the proof stale, and that `W_r` leaves room for the proof; until then it is sized on 26 million.
- **Base fees climb fast under full blocks** (an eighth per block, 100 times the floor after about 40 full blocks, under 7 minutes at 10-second blocks),
so `f = 100` is a judgment of what an attacker would pay, not a bound; keeping the fee up through a dispute that lasts hours costs the attacker the full blocks.
- **Burn share `b`:** `b > 0` is what makes a self-challenge cost something; a larger `b` lowers the watcher's reward for a given `S`.
- **Tension on `S`:** a larger `S` pays watchers more and also pays a malicious challenger more when an honest relayer fails to answer (below).
These values are illustrative; this document fixes none of them (see [Parameters](#parameters)).

### Griefing and spam

- **Wrongful challenges against an honest, online relayer.** Each costs the griefer `B` plus its fees and costs the claimant `C_cl · f` and a delay of up to `(2r + 1) W_r`.
If `B` is sized as above, the claimant is repaid with margin `m`. The delay applies to the challenged claim and what depends on it; a true claim of another relayer on the same block is not held back.
A griefer can open another dispute (another account, or the same account after the first ends) while the claim's window is still open; since the window is paused, not reset, it never runs out under continuous disputes, and each costs another `B`.
At `k = 16` with one-hour response windows, one dispute holds a claim for up to 13 hours.
- **Wrongful challenges against a relayer that cannot answer.** If the claimant misses any one deadline (an outage, a stopped module, a censoring sequencer, `autoDefend` off with nobody answering),
the challenger wins even on a true claim: it receives `B + S − burnt` and the relayer loses `S`.
The attacker's profit is about `S · (1 − b) − C_ch · f`, which is positive whenever (1) is met. This is the price of making the stake a watcher's reward.
It is why an honest relayer MUST be available within every `W_r`, and why `W_r` is a trade-off: long enough for a relayer to be reliably reachable, short enough to bound the delay a dispute causes.
- **Spam of false claims.** Each identity costs `S`; one lost dispute rejects all its pending claims and bars the account from staking again; the next spammer needs another `S` and another account.
Challenging each forgery costs `C_ch · f` and returns `B + S − burnt` per won dispute; dropping the dead claims costs fees and pays nothing (about 1.8 million per claim at the floor).
A watcher that holds a bond for each independent forger pending at once can challenge them all.
- **Duplicate challengers.** Several challengers racing on one false claim each pay fees; only the first dispute resolved in the challenger's favour gets `S − burnt`; the others take their bonds back by `CloseDispute`.
The protocol does not split the reward.

### Equilibrium and the watcher's dilemma

If every relayer is rational and the stake deters lying, no claim is false, no dispute happens, and watchers earn nothing.
Then watchers may stop watching, and lying pays (the verifier's dilemma).
The protocol does not solve it. It relies on A2: watchers are parties that have funds that depend on the attestation (a consumer's operators, curators and large holders) and that run the module
for their own protection; the challenger's share of a slashed stake is a reward on top.
A deployer SHOULD size `S` so that the reward is positive net of fees, and a consumer SHOULD run, or pay for, a watcher.

## Parameters

Fixed at `Initialize`; the program has no administrator and the config hash covers them, so no value can change: a new set of values is a new deployment with a new config hash.
"Default" is what the code uses when nothing else is chosen; most values have none: the initializer chooses them.
Suggested values come from the design documents and have not been agreed or deployed.

| Name | Meaning | Unit | Default | Allowed range | Set by | Changed by |
| --- | --- | --- | --- | --- | --- | --- |
| `network` | the Monero network followed | enum | none | Mainnet 0, Testnet 1, Stagenet 2 | initializer, from the checkpoint | nobody |
| `checkpoint` | the last block (height, hash, cumulative difficulty) of the checkpoint the chain grows from | block | none | at least 735 consecutive blocks, strictly increasing cumulative difficulty, each block's difficulty fits in 64 bits | initializer | nobody |
| `max_fork_depth` (`d`) | how far below the tip a fork may start and still be followed | blocks | `DEFAULT_MAX_FORK_DEPTH = 50` in the crate; 100 in the module's `initialize` when no checkpoint is given | `0 ≤ d < 21,600` | initializer | nobody |
| `retention` | main-chain blocks below the tip whose transactions can be placed | blocks | `KEEP_HEADERS = 21,600` (about 30 days) | fixed | the program | nobody |
| `second` | clock units per second | units | 1000 for LEZ | at least 1 | the program (`CLOCK_UNITS_PER_SECOND`) | nobody |
| `pow` | how proof of work is checked | enum | none | `Unchecked` (devnet), `FraudProof(params)` | initializer | nobody |
| `machine` | id of the step machine disputes run on | hash | the guest's `machine_id()` | MUST equal the guest's | initializer | nobody |
| `challenge_window` (`W_c`) | how long a claim is open to challenges, not counting time with a dispute open | clock units (ms) | none; suggested 6 hours (21,600,000) | `> 0`; MUST be far above 120,000 and cover detection, a person's decision and inclusion | initializer | nobody |
| `response_window` (`W_r`) | how long a party has for each move of a dispute | ms | none; suggested 1 hour (3,600,000); 15 minutes in the prototype | `> 0`; MUST be far above 120,000, and above the proving time plus one retry if the private one-step is used | initializer | nobody |
| `stake` (`S`) | a relayer's stake, which lets it claim | native base units | none | any `u128` (0 is accepted, and means no reward for watchers) | initializer | nobody |
| `burn_bps` (`b`) | the share of a slashed stake that is burnt | basis points | none; suggested 5,000 | 0 to 10,000 | initializer | nobody |
| `withdraw_delay` (`D_w`) | how long after `Unstake` a relayer may withdraw (also needs no claim pending) | ms | none | any; SHOULD exceed `W_c + (2r + 1) W_r` | initializer | nobody |
| `challenger_bond` (`B`) | a challenger's bond per dispute | native base units | none | any `u128` (0 accepted) | initializer | nobody |
| `split` (`k`) | parts each bisection move splits the range into | parts | none; suggested 16 | 2 to 1024 (`MAX_SPLIT`) | initializer | nobody |

Constants of the protocol (not configurable):

| Name | Meaning | Value |
| --- | --- | --- |
| `MAX_CLOCK_SKEW` | how long after its `now` a message stays valid | 120,000 ms |
| `MAX_PROVING_SKEW` | the same for a `StepVerdict` | 3,600,000 ms |
| `FUTURE_TIME_LIMIT` | most a header's timestamp may be ahead of `now` | 7,200 s |
| `RANDOMX_HARD_FORK` | least hard fork version accepted | 12 |
| `DIFFICULTY_WINDOW`, `DIFFICULTY_LAG`, `DIFFICULTY_CUT`, `DIFFICULTY_BLOCKS_COUNT` | Monero's difficulty rule: window, newest blocks left out, outliers cut from each end, blocks needed | 720, 15, 60, 735 |
| `TARGET_SECONDS` | Monero's block time target in the difficulty rule | 120 |
| `TIMESTAMP_CHECK_WINDOW` | blocks in the median-timestamp rule | 60 |
| `SEEDHASH_EPOCH_BLOCKS`, `SEEDHASH_EPOCH_LAG` | RandomX seed epoch and its lag | 2048, 64 |
| `KEEP_HEADERS` | main-chain height index kept below the tip | 21,600 |
| `MAX_STALLS` | stall pairs kept | 32 |
| `MAX_WINDOW_DELTA` | blocks in a pending block's window delta | 16 |
| `MAX_SPLIT` | largest split | 1,024 |
| `BPS` | basis points in a whole | 10,000 |
| step machine | cache 4,194,304 lines, depth 22; scratchpad 32,768 lines, depth 15; fill and hash chunks 256 lines; Argon2d 262,144 blocks, 3 passes; 8 programs of 256 instructions, 2048 iterations each | |
| `HEADER_FINALIZED` | event selector | first 8 bytes of `SHA-256("monero_attestation::HeaderFinalized")` |

Off-chain conventions of the reference module, not protocol values: a batch is 8 headers by default and at most 16 (a `ClaimHeaders` of 8 is about 3 million cycles, of 16 on a pending parent about 6 million);
its duties run every 20 seconds; it states `now` 5 seconds behind LEZ's clock.
LEZ's own caps bound every message: 10,000,000 cycles per transaction and about 1 MB per transaction.

## Security Considerations

### The security condition

For every **false** claim `X` (a claim whose run does not end where it says, or whose cache is not the seed's), the attestation does not finalize `X` if there is an honest watcher `w` such that:

1. **Detection in time.** `w` finds `X` false, a person decides to challenge, and `w`'s `Challenge` is included, while `X`'s counted time is below `W_c`.
The sum of detection time (a cache about 2 seconds, a hash about 1 second, and the module's 20-second tick), a person's decision time and inclusion latency MUST stay below `W_c`, less the 120-second skew a stated time can lose (rule 3 of [Time](#time)).
2. **Funds.** `w` holds `B` for each independent relayer with a false claim pending, and fees for every move.
3. **Every move lands.** After the claimant's `Bisect`, `w`'s `Choose` is included within `W_r` (less 120 seconds); after a missing claimant move, `w`'s `Timeout` is included at all (before the claimant's late move, if any).
The claimant has the same requirement: a false claimant that does not answer loses to `Timeout`; one that answers loses at the one step.
4. **Its view is right.** `w` computes RandomX correctly (A6) from the seed hash the attestation recorded for the claim.

If a false claim is not challenged, or if its challenger cannot complete the dispute, the claim becomes final and its block joins the chain.
A false header claim for a block that is not Monero's would join a branch; it moves the tip only if the branch is heavier within `d` (see below).
The loss from a successful forgery is bounded only by what consumers expose per attested header; this document has no bound for it, and no sizing of `S` or `B` provides one.

### What an attacker needs

| Attack | What it costs the attacker | What stops or bounds it | Condition |
| --- | --- | --- | --- |
| False header claim, no challenger | the stake is at risk only if caught: nothing otherwise | nothing in the protocol: A2 | an honest watcher is online for the window |
| False header claim, colluding challenger who loses on purpose | its fees and the bond (paid to the claimant: if the colluder is the claimant, nothing) | the window is paused, not reset, so it never runs out under open disputes; other watchers open their own disputes meanwhile; anyone may `Timeout` a colluder that does not move | an honest watcher; the colluder cannot prevent the window staying open |
| False cache claim | `S` | disputable the same way; a header relying on it cannot finalize until the cache claim is final; the header claim goes down with a rejected cache claim | an honest watcher for the cache claim's window. A cache claim that becomes final makes every header that names it unchallengeable |
| Spam of false claims | `S` per identity, one stake slashed whole at the first lost dispute | one dispute rejects all the claims of the identity; the account cannot stake again | watchers hold a bond per identity pending at once |
| Griefing honest claims | `B` and fees per dispute, more than the defender's cost if `B` is sized so | the bond; the delay is bounded per dispute by `(2r + 1) W_r` and per claim by the window and the bonds the attacker is willing to pay | `B ≥ (1 + m) · C_cl · f`; the claim is not the only claim of its block |
| A caught relayer challenges itself | `S · b` plus fees | the burnt share | `b > 0` |
| Challenging a relayer that cannot answer | `B` and `C_ch · f`, returned with `S − burnt` if the relayer misses a deadline | an honest relayer answers every move; `W_r` long enough to be reachable | the relayer is available; A3 |
| Raising LEZ's base fee during a dispute | the fees of the blocks it fills | stakes and bonds are sized for a ceiling `f` above the floor | `f` not exceeded for the length of a dispute |
| Censoring the watcher or the relayer | whatever it takes to influence the sequencer | a long enough `W_r`, LEZ's own censorship resistance | A3 |
| Private fork with real proof of work | hash power to out-work Monero from a fork point at most `d` blocks below the tip | the fork bound `d`; heaviest chain; A1 | a fork deeper than `d` is never followed; within `d`, A1 |
| A valid but orphaned or private-fork block claimed | the claim's fees | the block is true: no fraud proof applies; the fork choice and `d` decide; honest relayers claim the true chain | see `not_on_main_chain` |
| Rounding-mode or floating-point differences | | software floats with all four rounding modes, checked bit for bit against the reference library | A6 |
| A wrong checkpoint or seeds at `Initialize` | the cost of a deployment | consumers check; the config hash commits to the last checkpoint block, not to the rest | A5 |
| A parameter set that does not deter | the cost of a deployment | consumers check the config ([Consumers](#consumers)); nothing is checked by the program beyond `validate` | A9 |
| A front-run `Initialize` | | the deployer deploys again; consumers commit to the config hash | |

**What bounds the loss.** In the protocol: nothing but A2 and the fork bound. Not the stake: a stake is a payment to a watcher, not an insurance.
The consumer bounds it by exposure caps and confirmations, and by the stall history.

**Reorganisations.** A branch can reorganise the chain only if all its blocks are final (each through its own window) and its cumulative difficulty exceeds the tip's strictly, from a fork point within `d` of the tip.
A reorganisation of the attestation can therefore lag Monero's by a window, and cannot be deeper than `d`.

### Invariants

| Invariant | What enforces it |
| --- | --- |
| The chain holds only final blocks; a pending block reads as unknown. | `Finalize` is the only path that adds a block in fraud mode (`Attestation::finalize`, `HeaderChain::insert_settled`); `Submit` is refused (`WrongPowMode`). |
| A block joins the chain only after its claim's counted time `≥ W_c` with no dispute open, its cache claim final, and its parent in the chain. | `finalize`. |
| Every payout is funded: the vault holds what V1 and V2 deposited and V3 to V6 have not paid. | `Settlement` constructors; `resolve`, `withdraw`, `close_dispute`. |
| A stake is paid out at most once: slashing zeroes it and `Withdraw` removes the record; the record of a slashed relayer stays, so it cannot stake again. | `resolve`, `withdraw`, `stake`. |
| `stake.pending` is the number of the relayer's pending claims; a relayer with a pending claim cannot withdraw. | `open_claim`, `close`, `finalize`, `withdraw`. |
| `claim.open` is the number of open disputes on the claim, and its clock is paused exactly when `open > 0`. | `challenge`, `resolve`. |
| There is at most one dispute per `(claim, challenger)`; a claim id is never reused after it closes. | `challenge` (`DisputeExists`), `open_claim` (`ClaimExists`, `CLOSED`). |
| A block's cumulative difficulty is its parent's plus its difficulty; the tip's cumulative difficulty never decreases. | `submit_header`, `claim_header`, `insert_settled`, `insert_entry` (strict `>` for a reorganisation). |
| A branch is added only within `d` of the tip at that time. | `too_deep` at claim and at finalization. |
| The program changes no record that a message did not claim and trusts none it did not check. | the strict partial state; `applies`; `Apply`'s `expect`. |
| A dispute runs only on the step machine the config names. | `machine_params`; `one_step_verdict`'s machine check. |
| A verdict is accepted only from an actor of this program other than the root, after the step was checked. | `StepVerdict` handler. |

### Other points

- **Stated time.** Every window is accurate to the clock skew per stated time (rules 1 to 4 of [Time](#time)). It is not a security assumption on LEZ beyond A7, but a window of a few minutes is not safe.
- **Claims per height.** A claim's id includes its step count, so one relayer may hold several true claims on one block with different step counts. Nothing in the program bounds the number of claims at a height,
and the per-height index and every transaction that carries it grow with their number. A bound is not specified yet.
- **The checkpoint window.** The difficulty rule reads 735 timestamps and difficulties from the main window record. The config hash does not commit to those or to the seeds supplied at `Initialize`.
A consumer that does not check them trusts the initializer for them (A5) for about the first 735 blocks after `Initialize`, after which the window is made of attested blocks.
- **A bug in the step machine** (A6) changes who wins disputes. The program is immutable and a fix is a new deployment. The machine id binds a config to one machine version.
- **Duplicate claims and `ClaimHeaders` order.** A batch is atomic: one bad header refuses all, which costs the cycles run.

## Future Work

- **Bind the checkpoint's window and seeds** into the config hash, or specify a check of the head and records against Monero that consumers run, so that A5 reduces to the checkpoint's last block.
- **Bound the claims per height**, or per relayer, or require a claim's step count to be the true one by other means; specify what a watcher does against many true claims on one block.
- **Parameter validation** at `Initialize`: a non-zero stake and bond, windows above the clock skew, `D_w` at least `W_c + (2r + 1) W_r`. Not specified yet; consumers check.
- **Paying relayers.** Nothing pays them. A share of an operator's fee, or a protocol reward, is not specified.
- **Splitting the reward** among several challengers of one false claim, or rewarding the first with a part of `S`, is not specified.
- **Two-phase private one-step**, so that a griefer cannot make a claimant's proof stale by opening another dispute on the same claim.
The design document that describes it (`docs/gas.md`) is referenced but is not in the repository.
- **A larger split** (64 or 256: 3 rounds over a hash, 8 KB per move), which halves a dispute's delay; not measured. A one-round dispute with a committed trace, and a hybrid with a validity proof of the hash in place of the rounds, are not designed.
- **Cheaper finalizing**: the main-chain window record (about 12 KB) is rewritten by every finalized header; chunking it saves about 0.2 million cycles a header.
- **Stall history in fraud mode.** The stall history records the lag at finalization, which includes `W_c`; a lag measure that does not is not specified.
- **An on-chain check of the program's image** by a consumer in its own transaction (an `AssertHeader { image_id, immutable }` in LEZ's program loader). Today every client checks.
- **Deployment.** No `FraudProof` attestation is deployed. The values in [Parameters](#parameters), the stake and bond sizes, and the run against a real sequencer through `lez_core` are open.
- **Alternatives** kept on record and not being built: a Monero header zone (cross-zone messaging into LEZ is removed and being redesigned), and zero-knowledge proofs of every header.
- **Relayer links.** The `acts_for` field is opaque; the rules for a consumer to link relayers to its records are the consumer's.

## Appendix A: Divergences from the Design Docs

Where `README.md` or `docs/fraud-proofs.md` and the code disagree, this document follows the code.
Everything else in the design documents that this document states was checked against the code.

| # | The design documents say | The code does | Where |
| --- | --- | --- | --- |
| 1 | A slashed stake goes "half to the challenger and half burnt" (`docs/fraud-proofs.md` lines 562 and 579). | The burnt share is the parameter `burn_bps`, any value from 0 to 10,000: `burnt = ⌊S · burn_bps / 10000⌋`, the rest to the challenger. Half is one choice (`burn_bps = 5000`); the code requires nothing of it. | `crates/monero-lightclient/src/fraud.rs:266-284` (`validate`, `burnt`), `:1558-1570` (`resolve`) |
| 2 | The shortest dispute is "6 rounds × 2 response windows" (`docs/fraud-proofs.md:341`). | A dispute can last `(2r + 1) · W_r`: each round is a `Bisect` and a `Choose`, and the one step is a further move with a deadline of its own. For a hash at a split of 16 that is 13 windows, not 12. | `crates/monero-lightclient/src/fraud.rs:1307-1358` (`challenge` sets the first deadline), `:1362-1448` (each move sets the next) |
| 3 | `docs/gas.md` describes the private one-step and its two-phase form (`docs/fraud-proofs.md:333`, `:339`, `:361`; `README.md:356`). | The file is not in the repository (`docs/` holds only `fraud-proofs.md`). The private one-step this document specifies is the single-phase form in the code. | `docs/` |
| 4 | The module's `initialize` starts from the node's tip "with 100 blocks' fork bound" (module API doc); the crate's constant is `DEFAULT_MAX_FORK_DEPTH = 50`. | Both exist; neither is a protocol value. `max_fork_depth` is whatever the initializer puts in the checkpoint. | `module/rust-lib/src/glue.rs:94`, `crates/monero-lightclient/src/chain.rs:72` |

Gaps rather than divergences, which the documents do not mention and this document states as they are:

- The config hash does not cover the checkpoint's earlier entries or its seeds ([Initialization](#initialization)).
- Nothing bounds the number of claims at one height ([Security Considerations](#other-points)).
- `FraudProofParams::validate` accepts a stake or bond of zero, a withdraw delay shorter than a dispute and windows shorter than the clock skew (`fraud.rs:268-277`).

## Copyright

Copyright and related rights waived via [CC0](https://creativecommons.org/publicdomain/zero/1.0/).

## References

- [RFC 2119: Key words for use in RFCs to Indicate Requirement Levels](https://www.rfc-editor.org/rfc/rfc2119)
- [COSS: Consensus-Oriented Specification System](https://github.com/vacp2p/rfc-index/blob/main/vac/1/coss.md)
- [`logos-oracle-zone` LIP](https://github.com/logos-co/logos-lips/blob/master/docs/anoncomms/raw/logos-oracle-zone.md), the style this document follows
- [`README.md`](../README.md) and [`docs/fraud-proofs.md`](fraud-proofs.md) of this repository, the design
- Code, at the commit named in [Format Specification](#format-specification):
  - `crates/monero-attestation-types`: the messages, constants and record keys
  - `crates/monero-lightclient`: `attestation.rs` (config, head, stall history), `chain.rs` (header chain), `difficulty.rs`, `fraud.rs` (claims, disputes, stakes)
  - `crates/monero-evidence`: block hashing and inclusion proofs
  - `crates/monero-randomx`: the step machine, its commitments and witnesses
  - `program/methods/guest/src/bin/attestation.rs`: the LEZ program
  - `module/rust-lib/src/duties.rs`: the reference off-chain duties
- [RandomX specification](https://github.com/tevador/RandomX/blob/master/doc/specs.md)
- [Argon2 (RFC 9106)](https://www.rfc-editor.org/rfc/rfc9106)
- Monero's `next_difficulty` and `check_hash` (`src/cryptonote_basic/difficulty.cpp`)
