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

* Config: `configure({ network, account, attestation })` (network
  `mainnet`|`stagenet`|`testnet`|`regtest`; `account`, the LEZ account that
  signs relayed headers, and `attestation`, the program `relay` feeds and
  `attestation("")` reads, in hex; either may be empty), `get_config`.
* From the node: `height()`; `block(height)` (`{ height, hash, header,
  txRoot, txHashes }`, the miner transaction first); `evidence(txid)`: the
  pruned transaction (`tx`), its place in its block (`inclusion`: header,
  transaction count, index and Merkle branch), `height`, `blockHash`,
  `confirmations` on the node, `borsh` (all of it as borsh, hex: what
  `zxmr_module` decodes) and, with an attestation configured, `attested`:
  where it places the transaction (`{ blockHash, height, timestamp,
  confirmations }`) or null and `attestedError`;
  `checkpoint(top, max_fork_depth)`: the tip and the borsh an attestation
  program's `Initialize` carries.
* Attestations: `attestation(program)` (hex, or empty for the configured
  one): its root (the tip and fork bound, `chain`; its published `config`;
  its `stalls` history), with `program` and `configHash`, the hash a program
  reading it commits to; `place(program, txid)`: where it places a
  transaction, as a program reading it would see it.
* Relaying: `relay(max_blocks)` submits the headers the configured
  attestation has not seen, up to `max_blocks` (`{ from, to }`, the heights
  sent; anyone may); `submit_header(height)` sends one (`{ hash }`). Each
  header is one transaction, signed by the configured account, which waits
  for its block before the next.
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

* **A watcher.** With fraud proofs ([stage 4](../docs/fraud-proofs.md)), a
  watcher compares the attestation's headers with its node's chain and
  challenges a false one within the challenge window. It belongs here: the
  module already reads the node and the attestation's records
  (`MoneroAttestation::record`). It is not built, and the devnet attestation
  this module talks to checks no proof of work and takes no challenges.
* **Relaying to a `FraudProof` attestation.** `relay` sends `Submit`s,
  which only an `Unchecked` attestation takes. Staking, `ClaimHeaders` and
  `FinalizeAll` are sent by `attestation_smoke` (`program/smoke`), not yet
  by this module.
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
