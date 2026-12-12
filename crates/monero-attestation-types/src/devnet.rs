//! A synthetic Monero chain for devnets and tests: a checkpoint and the
//! headers that follow it, as anyone may submit them. The hashes and
//! timestamps are made up and nothing is mined; the attestation program
//! accepts them because it does not check proof of work (`devnet` feature).

use monero_lightclient::{
    attestation::PowMode,
    chain::{seed_height, CheckpointEntry, HeaderChain, DEFAULT_MAX_FORK_DEPTH},
    difficulty::DIFFICULTY_BLOCKS_COUNT,
    keys::Network,
    merkle, Hash,
};
use monero_oxide::{block::BlockHeader, primitives::keccak256};

use crate::{Checkpoint, Claim};

/// A header as the attestation program takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// The serialized header.
    pub header: Vec<u8>,
    /// The root of its transaction tree.
    pub tx_root: Hash,
    /// Its transaction count.
    pub tx_count: u64,
}

impl Header {
    /// The `Submit` message for it at `now` on `claims`.
    pub fn submit(&self, now: u64, claims: Vec<Claim>) -> crate::AttestationMessage {
        crate::AttestationMessage::Submit {
            now,
            header: self.header.clone(),
            tx_root: self.tx_root,
            tx_count: self.tx_count,
            claims,
        }
    }
}

/// Height of the first checkpoint block.
pub const BASE: u64 = 3_000_000;
/// Timestamp of the first checkpoint block (seconds).
pub const START: u64 = 1_700_000_000;
/// Seconds between blocks.
pub const BLOCK_TIME: u64 = 120;

/// 735 blocks of difficulty 1000 from [`BASE`], the first at [`START`],
/// with the seeds below it.
pub fn checkpoint() -> Checkpoint {
    checkpoint_from(START)
}

/// [`checkpoint`] with its first block at `start` (seconds). A devnet that
/// wants its light client current picks `start` so that the tip is near the
/// wall clock: a tip far behind LEZ time reads as a stalled chain to
/// markets (`max_chain_lag`).
pub fn checkpoint_from(start: u64) -> Checkpoint {
    let n = DIFFICULTY_BLOCKS_COUNT as u64;
    let entries = (0..n)
        .map(|i| CheckpointEntry {
            height: BASE + i,
            hash: keccak256((BASE + i).to_le_bytes()),
            timestamp: start + i * BLOCK_TIME,
            cumulative_difficulty: u128::from(i + 1) * 1000,
        })
        .collect();
    let mut seeds: Vec<(u64, Hash)> = (BASE..BASE + 100_000)
        .map(seed_height)
        .filter(|&h| h < BASE)
        .map(|h| (h, keccak256(h.to_le_bytes())))
        .collect();
    seeds.dedup();
    Checkpoint { entries, seeds, max_fork_depth: DEFAULT_MAX_FORK_DEPTH, network: Network::Mainnet }
}

/// Builds the headers that follow [`checkpoint`], tracking them in a light
/// client of its own.
pub struct Relay {
    /// The relay's view of the chain, as the program will have it.
    pub chain: HeaderChain,
    /// The hash of the last header built.
    pub last: Hash,
    nonce: u32,
    /// Each block built: its header and transaction leaves.
    blocks: std::collections::BTreeMap<Hash, (Vec<u8>, Vec<Hash>)>,
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

impl Relay {
    /// A relay at [`checkpoint`].
    pub fn new() -> Self {
        Self::at(&checkpoint())
    }

    /// A relay at `checkpoint`.
    pub fn at(checkpoint: &Checkpoint) -> Self {
        let chain = checkpoint.chain().expect("valid checkpoint");
        Relay { last: chain.tip().hash, chain, nonce: 0, blocks: Default::default() }
    }

    /// The next header on the tip, carrying `txs` after a coinbase leaf; the
    /// relay's chain moves to it.
    pub fn next(&mut self, txs: &[Hash]) -> Header {
        let tip = self.chain.tip().hash;
        self.next_on(tip, txs)
    }

    /// [`Relay::next`] on the known block `parent`, which may be off the main
    /// chain (a fork).
    pub fn next_on(&mut self, parent: Hash, txs: &[Hash]) -> Header {
        let tip = *self.chain.get(&parent).expect("known parent");
        self.nonce += 1;
        let header = BlockHeader {
            hardfork_version: 16,
            hardfork_signal: 16,
            timestamp: tip.timestamp + BLOCK_TIME,
            previous: tip.hash,
            nonce: self.nonce,
        }
        .serialize();
        let mut leaves = vec![keccak256([&tip.hash[..], &self.nonce.to_le_bytes()].concat())];
        leaves.extend_from_slice(txs);
        let tx_root = merkle::root(&leaves).expect("not empty");
        self.last = self
            .chain
            .submit_header(&header, &tx_root, leaves.len() as u64, &PowMode::Unchecked)
            .expect("valid header");
        self.blocks.insert(self.last, (header.clone(), leaves.clone()));
        Header { header, tx_root, tx_count: leaves.len() as u64 }
    }

    /// The header and transaction leaves (coinbase first) of `block`, a
    /// block this relay built.
    pub fn block(&self, block: &Hash) -> Option<(&[u8], &[Hash])> {
        self.blocks.get(block).map(|(h, l)| (h.as_slice(), l.as_slice()))
    }

    /// The inclusion proof of `tx_hash` in `block`, a block this relay built.
    pub fn prove_in(&self, block: &Hash, tx_hash: &Hash) -> Option<monero_lightclient::block::InclusionProof> {
        let (header, leaves) = self.blocks.get(block)?;
        monero_lightclient::block::InclusionProof::from_leaves(header.clone(), leaves, tx_hash)
    }
}
