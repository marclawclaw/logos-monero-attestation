//! Synthetic Monero header chains, for tests and demos, and (re-exported)
//! `monero-evidence`'s synthetic transactions and wallets.
//!
//! The chains skip proof of work. Never use these as real evidence.

use alloc::{collections::BTreeMap, vec, vec::Vec};

pub use monero_evidence::sim::*;
use monero_oxide::block::BlockHeader;

use crate::{
    block::InclusionProof,
    chain::{seed_height, CheckpointEntry, HeaderChain, PowVerifier},
    merkle,
    util::keccak256,
    Hash,
};

/// A [`PowVerifier`] that accepts everything. For synthetic chains only.
pub struct UncheckedPow;

impl PowVerifier for UncheckedPow {
    fn verify(&self, _: &Hash, _: &[u8], _: u128) -> bool {
        true
    }
}

/// A synthetic chain: a [`HeaderChain`] plus the blocks mined on it.
pub struct SimChain {
    /// The light client tracking the chain.
    pub chain: HeaderChain,
    blocks: BTreeMap<Hash, (Vec<u8>, Vec<Hash>)>,
    tx_blocks: BTreeMap<Hash, Hash>,
    nonce: u32,
}

impl Default for SimChain {
    fn default() -> Self {
        Self::new()
    }
}

/// Seconds between synthetic blocks.
pub const SIM_BLOCK_TIME: u64 = 120;

impl SimChain {
    /// The hash [`SimChain::new`] gives its checkpoint block at `height` (and
    /// seed blocks below it).
    pub fn checkpoint_hash(height: u64) -> Hash {
        keccak256(height.to_le_bytes())
    }

    /// A chain checkpointed at height 3,000,000 with 735 blocks of difficulty
    /// 1000, with the default fork bound.
    pub fn new() -> Self {
        Self::with_max_fork_depth(crate::chain::DEFAULT_MAX_FORK_DEPTH)
    }

    /// [`SimChain::new`] under another attestation id, as a second source of
    /// chain state would be.
    pub fn with_attestation(mut self, attestation: Hash) -> Self {
        self.chain = self.chain.with_attestation(attestation);
        self
    }

    /// [`SimChain::new`] following `network`.
    pub fn on_network(network: crate::keys::Network) -> Self {
        Self::build(network, crate::chain::DEFAULT_MAX_FORK_DEPTH)
    }

    /// [`SimChain::new`] whose forks may start up to `max_fork_depth` blocks deep.
    pub fn with_max_fork_depth(max_fork_depth: u64) -> Self {
        Self::build(crate::keys::Network::Mainnet, max_fork_depth)
    }

    fn build(network: crate::keys::Network, max_fork_depth: u64) -> Self {
        let base = 3_000_000u64;
        let n = crate::difficulty::DIFFICULTY_BLOCKS_COUNT as u64;
        let checkpoint: Vec<CheckpointEntry> = (0..n)
            .map(|i| CheckpointEntry {
                height: base + i,
                hash: keccak256((base + i).to_le_bytes()),
                timestamp: 1_700_000_000 + i * SIM_BLOCK_TIME,
                cumulative_difficulty: u128::from(i + 1) * 1000,
            })
            .collect();
        let seeds: Vec<(u64, Hash)> = (base..base + 100_000)
            .map(seed_height)
            .filter(|&h| h < base)
            .map(|h| (h, keccak256(h.to_le_bytes())))
            .collect();
        let chain =
            HeaderChain::from_checkpoint_on(network, &checkpoint, &seeds, max_fork_depth).expect("valid checkpoint");
        SimChain { chain, blocks: BTreeMap::new(), tx_blocks: BTreeMap::new(), nonce: 0 }
    }

    /// Mine a block with `txs` on the main chain's tip.
    pub fn mine(&mut self, txs: &[Hash]) -> Hash {
        let tip = self.chain.tip().hash;
        self.mine_on(tip, txs)
    }

    /// Mine `n` empty blocks on the tip.
    pub fn mine_empty(&mut self, n: u64) {
        for _ in 0..n {
            self.mine(&[]);
        }
    }

    /// Mine a block with `txs` on `parent`, which may be off the main chain.
    pub fn mine_on(&mut self, parent: Hash, txs: &[Hash]) -> Hash {
        self.mine_with(parent, SIM_BLOCK_TIME, txs, &UncheckedPow).expect("valid synthetic header")
    }

    /// Mine a block with `txs` on `parent`, `seconds` after it, checked by `pow`.
    pub fn mine_with(
        &mut self,
        parent: Hash,
        seconds: u64,
        txs: &[Hash],
        pow: &impl PowVerifier,
    ) -> Result<Hash, crate::Error> {
        let parent = *self.chain.get(&parent).expect("known parent");
        self.nonce += 1;
        let header = BlockHeader {
            hardfork_version: 16,
            hardfork_signal: 16,
            timestamp: parent.timestamp + seconds,
            previous: parent.hash,
            nonce: self.nonce,
        }
        .serialize();
        let mut leaves = vec![keccak256([&parent.hash[..], &self.nonce.to_le_bytes()].concat())];
        leaves.extend_from_slice(txs);
        let root = merkle::root(&leaves).expect("not empty");
        let hash = self.chain.submit_header(&header, &root, leaves.len() as u64, pow)?;
        for tx in txs {
            self.tx_blocks.insert(*tx, hash);
        }
        self.blocks.insert(hash, (header, leaves));
        Ok(hash)
    }

    /// What submits the block `hash` mined here: its header, transaction
    /// root and transaction count.
    pub fn submission(&self, hash: &Hash) -> (Vec<u8>, Hash, u64) {
        let (header, leaves) = &self.blocks[hash];
        (header.clone(), merkle::root(leaves).expect("not empty"), leaves.len() as u64)
    }

    /// The inclusion proof for `tx_hash` in the block it was last mined in.
    pub fn prove(&self, tx_hash: &Hash) -> InclusionProof {
        self.prove_in(&self.tx_blocks[tx_hash], tx_hash)
    }

    /// The inclusion proof for `tx_hash` in `block`.
    pub fn prove_in(&self, block: &Hash, tx_hash: &Hash) -> InclusionProof {
        let (header, leaves) = &self.blocks[block];
        InclusionProof::from_leaves(header.clone(), leaves, tx_hash).expect("tx in block")
    }
}
