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
state: relayers post headers on a bond, a header becomes final once its
challenge window passes undisputed, and a dispute narrows the header's
RandomX computation down to one step that the program checks on LEZ, the
loser forfeiting its bond. One honest watcher keeps it safe. See
[How headers are verified](#how-headers-are-verified-optimistically-with-fraud-proofs).

## Status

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

1. ~~zXMR's migration to this repository (the checklist below)~~: done,
   zXMR depends on v0.1.0 (zxmr 7a62341..7e20fe7).
2. ~~The relaying improvements and `ExpectAtLeast`~~: v0.2.0. zXMR's half
   of the relayer links and its move to `ExpectAtLeast` or two phases are
   zXMR's ([Moving from v0.1 to v0.2](#moving-from-v01-to-v02)).
3. ~~A watcher, and `FraudProof` relaying from the module~~: v0.3.0. Next:
   a run against a local sequencer through `lez_core`, and the consumers'
   UI (zXMR's Relay page, Disputes).
4. Cheaper finalizing: the main chain's difficulty window (about 12 KB) is
   one record read and rewritten by every finalized header; chunking it
   would save about 0.2M cycles a header.
5. A module catalogue entry, once marclawclaw's catalogue exists.

### zXMR migration checklist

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

### What it is

v0.1.0 was zXMR's attestation code moved here unchanged, apart from
crate names and the config hash's domain tag (below); zXMR depends on this
repository since. The attestation verifies Monero's proof of work by
fraud-proof disputes (`PowMode::FraudProof`); a devnet can skip it
(`PowMode::Unchecked`): see
[How headers are verified](#how-headers-are-verified-optimistically-with-fraud-proofs).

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

A local build's image id depends on the machine (CI prints its own). At
v0.3.0 this machine's build is
`c70315d89a90f5f1d5d5c6d8db06a08c6c5d32be04fda580ba0d9d4377802a21` (v0.2.0's
was `12809503…`, v0.1.0's `489d20cd…`).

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
monero-lightclient = { git = "https://github.com/marclawclaw/logos-monero-attestation", tag = "v0.3.0" }
monero-attestation-types = { git = "https://github.com/marclawclaw/logos-monero-attestation", tag = "v0.3.0" }
monero_attestation_module = { git = "https://github.com/marclawclaw/logos-monero-attestation", tag = "v0.3.0", default-features = false }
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
| `configure({ network, account, attestation, autoRelay, autoWatch, batch })`, `get_config()` | The node's network, the LEZ account that signs relayed headers, the attestation program to relay to and read; whether to relay and to watch on its own, and the headers per claim. |
| `height()`, `block(height)` | From the node: its height; a block's hash, header, transaction root and hashes. |
| `evidence(txid)` | A transaction's pruned form, its inclusion proof, height and node confirmations, all of it as borsh hex, and where the configured attestation places it (`attested`). |
| `checkpoint(top, max_fork_depth)` | The 735-block checkpoint an attestation's `Initialize` carries, as borsh hex. |
| `attestation(program)` | An attestation's root: tip and fork bound, published config, stall history, and its config hash. |
| `place(program, txid)` | Where an attestation places a transaction, as a program reading it would see it. |
| `relay(max_blocks)`, `submit_header(height)` | Submit the headers the attestation lacks (`Unchecked` mode), one transaction each. |
| `relayer(program, relayer)` | A relayer's standing (`FraudProof` mode), from its stake record: `staked`, `amount`, `status`, `pending`, `claimed` and `finalized` header claims, `actsFor`. Empty arguments mean the configured attestation and account. |
| `set_acts_for(acts_for)` | Name the account the configured account relays for (hex, or empty for none), in its stake record on the configured attestation. |
| `stake()`, `unstake()`, `withdraw()` | The configured account's stake on the configured `FraudProof` attestation. |
| `suspicious_headers(program)` | The pending claims the module finds false: `claimHash`, `height`, `relayer`, `reason` (`invalid_pow`, `invalid_cache`, `forged_cache`, `not_on_main_chain`), `challengeable`, `windowEndsAt`, `challengeBond`, `challengers`. |
| `challenge(program, claim)` | A person's call: post the bond and start a dispute, which the module then plays to the end. Refused unless the module finds the claim false. |
| `dispute_status(program, claim)`, `disputes()` | The configured account's disputes: role, outcome, rounds, range, whose turn, deadline, bond. |
| `tick()` | Run the duties now (a worker runs them every 20 s). Events: `fraud_detected`, `dispute_changed`. |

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
* **Image ids are declared, not checked.** LEZ gives a program no way to
  check another's image id and immutability; a consumer records the
  attestation's image id as its deployer declared it.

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

## Consumers

Programs and apps that read Monero through this attestation. When the read
API changes, these have to follow. Add yours here.

| Consumer | What it checks | Status |
|---|---|---|
| [zXMR](https://github.com/marclawclaw/zxmr): bonded-vault Monero bridge | deposits paid to a vault's reserve (payment proofs), redemptions and handovers paid (justifications), reserve spends (key images), the stall history for its deadlines | prototype, on LEZ v0.4.1; depends on v0.1.0 (crates by tag, `monero_attestation_module` by flake input, this guest deployed) since zxmr 7e20fe7; v0.2.0 pending ([Moving from v0.1 to v0.2](#moving-from-v01-to-v02)) |
| [logos-xmr-fundraise](https://github.com/marclawclaw/logos-xmr-fundraise): a LEZ token sale for XMR | contributions paid to the sale address within a window of Monero heights (payment proofs), the seller's early spends (key images), the stall history for its registration deadline | prototype on LEZ v0.4.1, on v0.1.0's crates; guest built, not deployed |

The section below is copied from zXMR's README.

## How headers are verified: optimistically, with fraud proofs

Everything a consumer knows about Monero comes from the attestation. On
every header, as it arrives, the program checks:

* the links between blocks;
* median timestamps;
* the difficulty rule and cumulative work;
* transaction roots.

Monero's proof of work, the header's RandomX hash, is verified
optimistically, as an optimistic rollup verifies its state. A header is
claimed on a bond and stays pending through a challenge window; undisputed,
it becomes final. Anyone who recomputes the hash and finds it wrong
challenges it; the dispute narrows the computation to one RandomX step,
which the program checks, and the loser forfeits its bond. Safety rests on
one honest watcher, funded for a bond, whose messages LEZ does not censor
for a whole response window ([path 2](#path-2-optimistic-headers-with-fraud-proofs-the-design)).
A devnet can run the program in `Unchecked` mode, which skips the proof of
work; a consumer reads `pow` and treats an `Unchecked` attestation as a
devnet's.

Why optimistically: RandomX is verified directly with the reference library
(the light client's `randomx` feature, tested on mainnet blocks), but that
check cannot run where it would be needed:

* **Not in a LEZ program.** A light-mode RandomX check needs a 256 MiB
  cache built from a seed that changes every 2048 blocks. Then it runs
  about 16,000 cache-derived reads and about 4 million instructions of a
  random program, with floating point that the zkVM can only emulate.
  That comes to roughly a billion cycles or more per header (my
  estimate), 100 to 1,000 times the 10M cap. No program can hold the
  cache between messages.
* **Not in LEZ itself.** LEZ sequencers will not verify Monero headers.

So the design is path 2 below. Path 1, a Monero header zone, is the
alternative considered: it is blocked on LEZ, and it can later combine with
path 2. Either is a different attestation program, which a consumer names
(a zXMR curator, when opening a market), and neither changes the consumer.

### Path 1: a Monero header zone (alternative)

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

### Path 2: optimistic headers with fraud proofs (the design)

This is the design. The design, its attacks and its stages are in
[docs/fraud-proofs.md](docs/fraud-proofs.md).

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

#### Possible optimisations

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
* **A validity proof of the whole hash** would remove disputes, but
  RandomX in a zkVM costs billions of cycles. Prior work:
  [chainjump/randomx-sp1](https://github.com/chainjump/randomx-sp1) proves
  one light-mode RandomX hash in SP1, verified on Ethereum, at about 6.5G
  cycles for one block including building the 256 MiB cache (its own
  figures, not checked here). It proves the hash only, not that the block
  is on Monero's chain. At a block every two minutes that is far too
  costly for every header, but it may suit a proof on demand, in place of
  a dispute's rounds. Not measured here.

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
([docs/fraud-proofs.md](docs/fraud-proofs.md)).

* **Path 2 costs about 13.8M per header** (claim 6.5M, finalize 7.3M), or
  about 9.9G a day; 5.5M (3.9G a day) in batches of 8
  ([Relaying costs](#relaying-costs)); it was 18.3M at v0.1. Most of it
  is moving the difficulty window, about 12 KB per header, so the program
  can check difficulty and each header's proof of work without trusting
  anyone. Every header has to be relayed, whether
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
