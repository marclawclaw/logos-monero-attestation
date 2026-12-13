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
  16; `expectedImageId` and `allowMutable`, for a devnet's own build:
  below), `get_config`. `configure` returns the program check. `set_auto_defend(enabled)`
  switches `autoDefend` alone and saves it (`{ autoDefend }`): `configure`
  replaces the whole config, and a missing flag reads as off.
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
* Pushing by hand: `push_headers(to_height)` pushes the headers the
  configured attestation lacks up to `to_height` (capped at the node's
  tip), as the configured account, then stops: `ClaimHeaders` in the
  config's batches on a `FraudProof` attestation (the account staked
  first, `stake`; the duties finalize them once their windows run),
  `Submit` on an `Unchecked` one. Refused while `autoRelay` is on.
  `{ from, to }`: the heights pushed, `[from, to)`.
* Relaying: `relay(max_blocks)` submits the headers the configured
  attestation has not seen, up to `max_blocks` (`{ from, to }`, the heights
  sent; anyone may); `submit_header(height)` sends one (`{ hash }`). Each
  header is one transaction, signed by the configured account, which waits
  for its block before the next.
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
    attestation it submits headers instead.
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
  * While the module's own pass of the duties runs (it waits for each
    transaction's block), `challenge`, `push_headers`, `respond` and `tick`
    answer `busy: …` at once: try again a few seconds later.
    `dispute_status`, `disputes` and `awaiting` answer meanwhile from the
    state the last pass left. (A call
    waiting for the pass would wait for good: the pass's `lez_core` answers
    come through the module's main thread, the one the call holds.)
  * An account the module signs with on its own (`autoRelay` or
    `autoDefend`) is a **hot wallet**: the stake, and a bond, are at risk if it
    misbehaves or stops.

A header is sent as a `Submit` to the attestation's root: a dry run of
`Attestation::submit_header` on the records fetched from LEZ gives the claims
it carries, and the transaction declares the root, the account (signing) and
each claimed record, all under the attestation program. The message is dated
five seconds back, as the program accepts it in blocks stamped within two
minutes after its time.

## Used by

Planned, as zXMR moves to this module (its own `evidence`, `checkpoint`,
`relay` and `attestation` calls go):

* `zxmr_module` calls `evidence` for every proof it builds (deposits, spends,
  reports). It reads attestations' roots and records for its own dry runs
  through `lez_core` directly, since they are claims of its transactions.
* The zXMR app (`ui/`) reads `attestation("")` for its Relay tab and the
  Markets screen's header status.
* zXMR's `module/e2e/logosctl.sh` takes the checkpoint that starts the
  attestation from it, relays through it and reads the attestation back.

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
