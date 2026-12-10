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
returns the new root. Steps are chosen small enough that one runs well inside
the 10M-cycle cap. The final choice of chunk sizes waits for measurement.
Floating point is IEEE double in software, with all four rounding modes, so
the guest and every watcher compute the same bits as Monero's x86 code.

The step machine's code is versioned. Its **machine id**, the hash of its
version and constants, is part of the attestation config, so a market commits
to the exact machine its disputes run.

Rough sizes, to be measured:

| Claim | Steps | Bisection rounds |
|---|---:|---:|
| A cache (per seed) | ~790,000 (Argon2d) + 8 | ~20 |
| A hash (per header) | ~4.2M (VM instructions) + ~50,000 | ~23 |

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
2. **Commitments and the one-step check:** the Merkle state and the witness
   format, then each kind of step measured in the RISC Zero executor against
   the cycle cap and LEZ's message size. This is where the chunk sizes are
   chosen.
3. **Disputes in the attestation:** pending and final claims, cache claims,
   bisection, deadlines and bonds, written against an abstract step machine
   and tested with a toy one (`zxmr_monero::fraud`, `PowMode::FraudProof`):
   **done**. Then the attestation guest's messages: **not yet**.
4. **The watcher:** in the core module, it follows Monero, checks pending
   claims, challenges and answers disputes. Then a smoke run on a local
   sequencer with a forged header that is caught.
