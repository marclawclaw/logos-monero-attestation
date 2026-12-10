# Fraud proofs for Monero's proof of work

The design for checking RandomX proofs of work on LEZ without running RandomX
in a program: an attestation program that accepts headers optimistically and
settles disputes by narrowing a RandomX run down to one step. This is path 2
of [the proof-of-work gap](../README.md#the-proof-of-work-gap). Path 1, a
Monero header zone, waits for cross-zone messaging, which was removed from LEZ
([logos-execution-zone#1147](https://github.com/logos-blockchain/logos-execution-zone/pull/1147)).

Status: design. The stages at the end say what is built.

## What is trusted

* At least one honest watcher is online for each challenge window. It runs a
  Monero node (to know the real chain) and this crate's RandomX step machine
  (to answer disputes), and it holds enough for a challenger's bond.
* LEZ includes the watcher's messages before each response deadline. A LEZ
  sequencer that censors a watcher for a whole response window can make a
  fake header final.
* As before, Monero's honest majority of hash power: a proof of work shows
  work was done, not that the transactions are valid.

Nobody else is trusted. Anyone may submit headers, claim caches or
challenge.

## RandomX as a step machine

The hash a header's proof of work uses is `R = RandomX(K, H)`: `K` is the
seed block's hash (it changes every 2048 blocks) and `H` the header's hashing
blob. In light mode, the only mode a verifier can afford, it runs in two
parts, with the parameters Monero uses (`RandomX/src/configuration.h`):

1. **The cache, from `K` alone.** Argon2d fills 256 MiB (262,144 blocks of
   1 KiB, 3 passes, 1 lane, salt `RandomX\x03`). Then 8 SuperscalarHash
   programs are generated from `K`. A cache serves every header of a seed
   epoch.
2. **The hash, from the cache and `H`.** `Hash512(H)` seeds an AES generator
   that fills a 2 MiB scratchpad. Then 8 programs of 256 instructions are each
   generated and run for 2048 iterations. Each iteration reads one dataset
   item, which light mode computes from 8 cache lines and the superscalar
   programs. Finally `AesHash1R` fingerprints the scratchpad, and `Hash256`
   of the register file is `R`.

Both parts are written as one deterministic **step machine**. Its state is
committed by a single root:

* **Small state, hashed directly:** the phase, counters, VM registers, `fprc`
  (the rounding mode), `ip` and `ic`, generator states, and the current
  program.
* **Memory, in Merkle trees of 64-byte lines with SHA-256 nodes:** the cache
  (4,194,304 lines, depth 22) and the scratchpad (32,768 lines, depth 15).

A **step** does a bounded piece of work:

* one Argon2d block;
* generating one superscalar or VM program;
* a chunk of scratchpad filling or hashing;
* one VM instruction, or the start or end of an iteration, including its
  dataset item.

`step(state, witness) -> state'` takes the lines the step reads, with their
Merkle proofs against the state's roots. It checks them, does the work and
returns the new root. Every kind of step runs well inside the 10M-cycle cap
(measured below), with the chunks at 256 lines.
Floating point is IEEE double in software, with all four rounding modes, so
the guest and every watcher compute the same bits as Monero's x86 code.

The step machine's code is versioned. Its **machine id**, the hash of its
version and constants, is part of the attestation config, so a market commits
to the exact machine its disputes run.

| Claim | Steps | Bisection rounds (split 2 / 16) |
|---|---:|---:|
| A cache (per seed) | 786,440: 786,432 Argon2d blocks, 8 programs | 20 / 5 |
| A hash (per header) | about 4,237,000: 4.20M VM instructions, 33,041 others | 22-23 / 6 |

### Commitments and witnesses

`zxmr_randomx::commit`, `merkle` and `witness`:

* **Trees.** A leaf is SHA-256's compression function on the line (one
  64-byte block) and a node the compression of its two children, each from
  an initial state derived from a tag ("leaf", "node"), with no padding
  block: one compression per node, which risc0 accelerates. The roots of
  all-zero trees are compile-time constants.
* **State root.** `SHA-256(tag || programs || cache root || scratchpad root
  || borsh(small state))`. **Programs** is a hash chain over the
  superscalar programs, one link per program: in the cache part the
  programs generated so far (so a superscalar step carries none of the
  earlier ones), in the hash part the cache's eight, which is what a cache
  claim's `CacheCommit.programs` names.
* **Start and end.** `cache_start(K)` and `hash_start(commit, H)` are state
  roots over zero regions (constants) or the claimed cache root: no memory
  work. The halted roots are tagged hashes of the result only,
  `cache_end(cache root, programs)` and `hash_end(R)`. The last step lands
  on exactly those, and a halted root steps to itself given what it
  commits to.
* **Witness.** The small state and the three hashes, which must hash to the
  agreed root; one opening per line the step touches, in the order it first
  touches it (the line if first read, only its old leaf hash if first
  written); and per region a multiproof of those lines (the siblings the
  walk to the root cannot compute). The step runs on the openings; a line
  touched again is served from what the step already read or wrote, so a
  line read twice (a loop start), read and rewritten (`ISTORE`) or written
  twice (a loop end) is opened once. Addresses that depend on earlier reads
  come out of the step itself. Then the multiproof gives the old roots,
  which must be the committed ones, and the new ones. A witness that does
  not open the root, a state no run reaches, or programs that do not hash
  to the commitment are refused.
* **The superscalar programs** are needed by every loop end (each dataset
  item runs all eight) and by nothing else. They are 31 KB, so they ride in
  the witness of loop ends only: a loop end's witness is 40 KB, 4% of a
  transaction, and checking the programs is part of its 1.07M cycles. The
  alternative, storing them in the cache claim's account for the guest to
  read, would put 31 KB on chain for every seed epoch whether disputed or
  not, and loading an account costs cycles like reading a message does
  (about 85k per 12 KB record in `Prune`). Disputes are rare and one-step
  moves rarer, so the witness pays.
* **Provers.** `zxmr_randomx::prover::Run` keeps full memory and its trees,
  rehashed lazily, and gives the root and witness at any step. Going back
  restores the nearest checkpoint: the hash part takes one every 65,536
  steps (2 MiB each), the cache part (256 MiB) one where the party asks,
  at the range it agrees on. A whole dispute over a hash (22 rounds) or a
  cache (5 rounds, split 16) takes seconds on the host.

### Measured

The one-step check in the RISC Zero executor
(`program/cycles`, `cargo run --release -p zxmr-cycles --bin randomx`),
the most over real witnesses of each kind (897 witnesses from one cache and
one hash), against LEZ v0.4.1's caps: 10,000,000 cycles per transaction
(`MAX_GAS_EXEC`) and about 1 MB per transaction (a block's storage gas,
its bytes, is at most `MAX_GAS_STOR` = 1,000,000, in
`lez/programs/fee/core/src/market.rs`; the transaction size cap at the
default `max_block_size` is 1 MiB - 2 KiB, `DEFAULT_MAX_BLOCK_SIZE` in
`lez/system_accounts/src/lib.rs` less `BLOCK_OVERHEAD` in
`lez/sequencer/core/src/config.rs`).

| Step | Per run | Cycles | Witness bytes |
|---|---:|---:|---:|
| Argon2d block 0 or 1 (Blake2b from `H0`) | 2 | 441,441 | 1,757 |
| Argon2d block, pass 0 (2 blocks read) | 262,142 | 357,198 | 4,445 |
| Argon2d block, passes 1-2 (3 blocks read) | 524,288 | 400,528 | 5,181 |
| SuperscalarHash program generation | 8 | 975,596 | 650 |
| `Hash512` of the input | 1 | 34,180 | 710 |
| Fill chunk (256 lines written) | 128 | 1,648,456 | 9,310 |
| VM program generation | 8 | 191,372 | 3,194 |
| Loop start (2 lines read) | 16,384 | 148,311 | 4,220 |
| VM instruction on registers (any rounding mode; `CBRANCH`, `CFROUND`) | | 95,117 | 3,194 |
| `FSQRT_R` | | 106,228 | 3,194 |
| VM instruction with a memory operand | | 121,551 | 3,739 |
| `FDIV_M` | | 124,085 | 3,739 |
| `ISTORE` | | 130,656 | 3,739 |
| Loop end (dataset item: 8 programs, 8 cache lines; 2 lines written) | 16,384 | 1,068,064 | 40,184 |
| `Hash512` between programs | 7 | 114,286 | 3,194 |
| Hash chunk (256 lines read) | 128 | 1,737,376 | 20,062 |
| Finalize (`AesHash1R`, `Hash256`) | 1 | 87,196 | 3,194 |
| A halted state | | 3,014 | 65 |

The costliest step uses 17% of the cycle cap and the largest witness 4% of
a transaction, so the chunk sizes stay at 256 lines. About 94k cycles of
every step are decoding the witness and hashing the small state twice (its
VM program is 2.6 KB of it). Not counted: reading the witness into the guest
and the dispute's records and messages, which the attestation guest adds.

## Two kinds of claim

* **A cache claim** `(K, cache root, superscalar hash, steps)` says that
  running the machine's cache part from `K` ends in that state. It is made
  once per seed epoch, by anyone, on a bond.
* **A header claim** is a header plus `(R, steps)`. The attestation checks
  everything it checks today, and also that `R` meets the header's
  difficulty, that `R`'s final state is reachable from the agreed start, and
  that the seed's cache claim exists. The starting state is computable on LEZ:
  the cache claim's roots, `H`, and an empty scratchpad, whose root is a
  constant.

Either kind of claim is **pending** until its challenge window passes with no
dispute open. Then it is **final**. A header becomes final only once its
seed's cache claim is final, so a lie about the cache cannot make a header
final.

## Disputes

```mermaid
sequenceDiagram
    autonumber
    participant S as Claimant
    participant A as Attestation program
    participant C as Challenger
    C->>A: Challenge(claim, bond)
    Note over A: Agreed: step 0 (computable on LEZ).<br/>Disputed: the claimed final step N.
    loop until one step apart
        S->>A: Midpoint(root at step m)
        C->>A: Agree or disagree
    end
    S->>A: OneStep(witness for step i)
    Note over A: step(state i, witness) == claimed state i+1?
    A-->>C: if not: the claimant's bond, claim rejected
    A-->>S: if so: the challenger's bond
```

* **Who moves.** The claimant posts the roots that split the disputed range
  into `k` parts (the split factor; `k = 2` is the midpoint). The challenger
  picks the part whose start it agrees with and whose end it does not, which
  becomes the range. When the range is one step, the claimant supplies the
  witness for that step and the attestation runs it: if it steps the agreed
  root to the claimed one the claimant wins, if it steps elsewhere the
  challenger wins at once, and a witness that does not match the agreed root
  is refused (the claimant may send another before its deadline). Either
  party may concede at any time.
* **Deadlines.** Every move has a response window, counted from the last
  move. Once it has passed, anyone may call the timeout, and the party that
  was to move loses.
* **Ending a run.** A claim's final state must be a halted state carrying `R`
  (or the cache roots), and a halted state steps to itself. So a claim with
  the wrong step count is caught like any other wrong step. A claim of more
  steps than the run takes is true; one of zero steps is refused.
* **Several disputes at once.** A claim may face several disputes at once,
  one per challenger, so nobody can block honest challengers by occupying a
  single dispute slot. A claim's window is paused while any dispute on it is
  open, and resumes where it stopped, not from zero, when the last closes. A
  claim can be challenged only while its window has not run out, and becomes
  final only after it has, with no dispute open.
* **Several claims at once.** A claim is identified by its claimant and its
  content, so a block or a seed may have several claims. A false claim on a
  real block never stands in the way of a true one: the first true claim to
  become final makes the block final, and the others then close with their
  bonds returned.
* **What a lost claim takes with it.** A header claim whose parent is
  pending names the parent claim it builds on, and every header claim names
  its cache claim. A rejected header takes with it the claims built on it
  (unless their parent block became final through another claim), and a
  rejected cache claim takes every header claim that names it; no new claim
  can name a rejected one. Anyone drops them, one generation at a time, and
  each dropped claim's bond goes to the challenger who won against the claim
  it relied on. So a watcher need only defeat the first header of a fake
  branch to collect the bonds of all of it.
* **Losing a dispute.** If the challenger wins, the claim is rejected and the
  challenger takes the claimant's bond (and its own back). Other disputes on
  that claim close with their bonds returned. If the claimant wins, it takes
  the challenger's bond, and the claim goes on.
* **Stale claims.** A pending branch hangs from a final block within the fork
  bound. If the final chain moves on past the bound, or the final block it
  hangs from is pruned, before the branch is final, the branch can never
  join. Its claims close **stale** when their windows have run, with their
  bonds returned: nobody was shown wrong.
* **Bonds.** The winner takes the loser's bond. The attestation keeps bonds
  as amounts set by its config (a header claimant's, a cache claimant's, a
  challenger's), and each call that settles them returns the payouts for
  the program to make. What bonds are paid in (a token the config names,
  through LEZ's token programs, or native balance) is decided with the
  guest's messages.
* **The machine.** The step machine has an id, and the attestation refuses
  to run a dispute on a machine other than the one its config names.

The bisection can split into more than two parts per move, which means fewer
rounds but bigger messages. The split factor is a config value: a range
shorter than it splits into single steps.

## What the bridge sees

The bridge does not change. The attestation shows markets only **final**
headers: its tip is the heaviest chain of final headers, and only final
headers place transactions. A dispute holds the tip back. A tip that lags
pauses market deadlines through the stall history, as any relay stall does.

The attestation config gains:

* the machine id;
* the challenge window;
* the response window;
* the claimant and challenger bonds for headers and for caches;
* the bisection split factor.

`PowMode` gains `FraudProof`. The bridge's `devnet` gate keeps refusing
`Unchecked` and accepts `FraudProof`.

## Attacks considered

| Attack | What stops it |
|---|---|
| Fake header, no challenger | The trust assumption: one honest watcher is online for every window |
| Fake header, colluding challenger who loses on purpose | The window is paused, not reset, and other challengers can open their own disputes meanwhile |
| Fake cache claim | Disputable in the same way; headers relying on it stay pending until it is final |
| Griefing honest headers | Each dispute costs the challenger its bond. It delays the header by at most about rounds × 2 × response window, and deadlines pause meanwhile |
| Spamming fake headers | Each costs its submitter a bond. Watchers need enough bond capital to fund that many challenges, and bonds are sized for it |
| Censoring the watcher | A long enough response window, and LEZ's own censorship resistance |
| Rounding-mode or float differences | Software floats with all four rounding modes, checked bit for bit against the reference library on test vectors and mainnet blocks |

## Stages

1. **RandomX as a step machine** (`crates/zxmr-randomx`): pure Rust,
   `no_std`, software floats. Gives the same hash as the reference library on
   its test vectors and on mainnet blocks, and exposes the steps through a
   memory trait so they can run with full memory (watchers) or with witnesses
   (the guest). **Done:** RandomX's vectors and two mainnet blocks match; a
   cache is 786,440 steps (1.8 s on the host), a hash 4.24M (4.20M VM
   instructions, 1.0 s).
2. **Commitments and the one-step check** (`zxmr_randomx::{merkle, commit,
   witness, prover}`, and the `fraud-proof` feature's `StepMachine`): the
   Merkle state, the witness format, the verified step, a prover with
   checkpoints, each kind of step measured in the RISC Zero executor against
   the cycle cap and LEZ's transaction size. **Done:** honest witnesses of
   every kind of step verify against full runs and tampered ones are
   refused; real disputes in the attestation convict a forged `R` after 22
   rounds over a whole hash, and a forged cache claim, in seconds; the
   costliest step takes 1.74M cycles, the largest witness 40 KB, so the
   chunks stay at 256 lines ([measured](#measured)).
3. **Disputes in the attestation:** pending and final claims, cache claims,
   bisection, deadlines and bonds, written against an abstract step machine
   and tested with a toy one (`zxmr_monero::fraud`, `PowMode::FraudProof`):
   **done**. Then the attestation guest's messages: **not yet**.
4. **The watcher:** in the core module, it follows Monero, checks pending
   claims, challenges and answers disputes. Then a smoke run on a local
   sequencer with a forged header that is caught.
