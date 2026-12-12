# monero_attestation_module

> **Status (wip/attestation-module):** parked here, to move into its own
> repository. Written and tested on its own: `cargo test` (unit, and the
> regtest relay/evidence/place test) passes, and `nix build .#lgx-portable`
> builds the package. Next steps: move `attestation-module/` to the new
> repository, and point its crate's `zxmr-monero`/`zxmr_attestation_types`
> deps at this repository by `rev`, and its regtest test's `#[path]` node
> helper at a copy; then have `zxmr_module` call it for `evidence` and drop
> its own `evidence`, `checkpoint`, `relay` and `attestation` (and update
> `ui/`, `module/e2e/logosctl.sh` and CI to call the new module).

Monero on LEZ as a Logos core module, written in Rust. A state attestation
program is a Monero light client on LEZ: anyone submits block headers to it,
and other programs read from it which blocks are on Monero's main chain. This
module does the generic work around one, for any program that reads it: the
zXMR bridge ([`zxmr_module`](../module/README.md)) or a token sale that takes
XMR ([xmr-sale](../docs/xmr-sale.md)).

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

A header is sent as a `Submit` to the attestation's root: a dry run of
`Attestation::submit_header` on the records fetched from LEZ gives the claims
it carries, and the transaction declares the root, the account (signing) and
each claimed record, all under the attestation program. The message is dated
five seconds back, as the program accepts it in blocks stamped within two
minutes after its time.

## Used by

* `zxmr_module` calls `evidence` for every proof it builds (deposits, spends,
  reports). It reads attestations' roots and records for its own dry runs
  through `lez_core` directly, since they are claims of its transactions.
* The zXMR app (`ui/`) reads `attestation("")` for its Relay tab and the
  Markets screen's header status.
* `module/e2e/logosctl.sh` takes the checkpoint that starts the attestation
  from it, relays through it and reads the attestation back.

## Not done

* **A watcher.** With fraud proofs ([stage 4](../docs/fraud-proofs.md)), a
  watcher compares the attestation's headers with its node's chain and
  challenges a false one within the challenge window. It belongs here: the
  module already reads the node and the attestation's records
  (`MoneroAttestation::record`). It is not built, and the devnet attestation
  this module talks to checks no proof of work and takes no challenges.
* No catalogue has the module yet: CI builds it and installs the `.lgx`.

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

The crate depends on `zxmr-monero` and `zxmr_attestation_types` by git
revision: the builder compiles only `rust-lib/`. `zxmr_module` depends on this
crate the same way (for its types and, in its tests, the logic itself), so
bump the `rev` in `module/rust-lib/Cargo.toml` after changing it.

`flake.nix` adds `tor_module` to this module's dependencies for bundling
(`configFor`): `monero_node_module` needs it but publishes no config, so
without it a bundle of this module, or of `zxmr_module` and the app above it,
leaves Tor out.
