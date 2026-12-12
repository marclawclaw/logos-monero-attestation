# monero-ed25519 0.1.0, vendored for the attestation guest (from zXMR)

Unchanged from crates.io (MIT, see LICENSE) except in `src/point.rs`:
`Point::biased_hash` computes its `A`, `-A` and `Z` constants at run time
instead of in `const` items. risc0's accelerated `crypto-bigint` patch, which
the guest needs for accelerated `curve25519-dalek`, does not provide
`Residue::new` or `pow` as `const fn`, so the original does not build with it.
The guest's `[patch.crates-io]` points `monero-ed25519` here.
