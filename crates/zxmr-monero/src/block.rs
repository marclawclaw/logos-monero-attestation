//! Block hashes and transaction inclusion proofs.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use monero_oxide::block::{Block, BlockHeader};
use serde::{Deserialize, Serialize};

use crate::{
    merkle,
    util::{keccak256, write_varint},
    Error, Hash,
};

/// Monero hashes block 202612 to a different value than the one in its chain.
const CORRECT_BLOCK_HASH_202612: Hash = [
    0x42, 0x6d, 0x16, 0xcf, 0xf0, 0x4c, 0x71, 0xf8, 0xb1, 0x63, 0x40, 0xb7, 0x22, 0xdc, 0x40, 0x10, 0xa2, 0xdd, 0x38,
    0x31, 0xc2, 0x20, 0x41, 0x43, 0x1f, 0x77, 0x25, 0x47, 0xba, 0x6e, 0x33, 0x1a,
];
const EXISTING_BLOCK_HASH_202612: Hash = [
    0xbb, 0xd6, 0x04, 0xd2, 0xba, 0x11, 0xba, 0x27, 0x93, 0x5e, 0x00, 0x6e, 0xd3, 0x9c, 0x9b, 0xfd, 0xd9, 0x9b, 0x76,
    0xbf, 0x4a, 0x50, 0x65, 0x4b, 0xc1, 0xe1, 0xe6, 0x12, 0x17, 0x96, 0x26, 0x98,
];

/// A parsed block header with the commitments needed to hash the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashedHeader {
    /// The header fields.
    pub header: BlockHeader,
    /// The block hash.
    pub hash: Hash,
    /// The blob RandomX hashes for proof of work.
    pub pow_blob: Vec<u8>,
}

/// Hash a block from its serialized header, its transaction tree root and the
/// number of transactions (including the miner transaction).
pub fn hash_block(header: &[u8], tx_root: &Hash, tx_count: u64) -> Result<HashedHeader, Error> {
    let mut r = header;
    let parsed = BlockHeader::read(&mut r).map_err(|_| Error::MalformedHeader)?;
    if !r.is_empty() {
        return Err(Error::MalformedHeader);
    }
    // Hash the canonical serialization, as monerod does.
    let mut pow_blob = parsed.serialize();
    pow_blob.extend_from_slice(tx_root);
    write_varint(tx_count, &mut pow_blob);
    let mut hashing = Vec::with_capacity(pow_blob.len() + 3);
    write_varint(pow_blob.len() as u64, &mut hashing);
    hashing.extend_from_slice(&pow_blob);
    let mut hash = keccak256(&hashing);
    if hash == CORRECT_BLOCK_HASH_202612 {
        hash = EXISTING_BLOCK_HASH_202612;
    }
    Ok(HashedHeader { header: parsed, hash, pow_blob })
}

/// A proof that a transaction is in a block.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct InclusionProof {
    /// The serialized block header.
    pub header: Vec<u8>,
    /// The number of transactions in the block, including the miner transaction.
    pub tx_count: u64,
    /// The transaction's position (the miner transaction is 0).
    pub tx_index: u64,
    /// The Merkle branch from the transaction to the tree root.
    pub branch: Vec<Hash>,
}

impl InclusionProof {
    /// Build the proof for `tx_hash` from a full block.
    pub fn from_block(block: &Block, tx_hash: &Hash) -> Option<Self> {
        let mut leaves = Vec::with_capacity(block.transactions.len() + 1);
        leaves.push(block.miner_transaction().hash());
        leaves.extend_from_slice(&block.transactions);
        Self::from_leaves(block.header.serialize(), &leaves, tx_hash)
    }

    /// Build the proof for `tx_hash` from a header and the block's transaction hashes
    /// (miner transaction first).
    pub fn from_leaves(header: Vec<u8>, leaves: &[Hash], tx_hash: &Hash) -> Option<Self> {
        let index = leaves.iter().position(|h| h == tx_hash)?;
        Some(InclusionProof {
            header,
            tx_count: leaves.len() as u64,
            tx_index: index as u64,
            branch: merkle::branch(leaves, index)?,
        })
    }

    /// The block this proof places `tx_hash` in.
    pub fn block(&self, tx_hash: &Hash) -> Result<HashedHeader, Error> {
        let root = merkle::root_from_branch(tx_hash, self.tx_index, self.tx_count, &self.branch)
            .ok_or(Error::BadMerkleProof)?;
        hash_block(&self.header, &root, self.tx_count)
    }
}
