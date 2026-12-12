//! Binary Merkle trees over the 64-byte lines of a memory region.
//!
//! A region of `2^depth` lines is committed by a tree of fixed depth, with
//! SHA-256's compression function for every node:
//!
//! * a leaf is `compress(LEAF_IV, line)`: a line is exactly one 64-byte
//!   block;
//! * an inner node is `compress(NODE_IV, left || right)`.
//!
//! `LEAF_IV` and `NODE_IV` are SHA-256's initial state compressed with a
//! block naming the role, so leaves and nodes are hashed in different domains
//! (the depth is fixed anyway, so a leaf is never read as a node). One
//! compression per node, without SHA-256's padding block, halves the cost of
//! a tree; RISC Zero accelerates the compression function directly.
//!
//! The roots of all-zero trees ([`empty_root`]) are constants, computed at
//! compile time, so a zeroed region's root costs nothing.
//!
//! A step touches a few lines, so its witness is a **multiproof**: the leaves
//! it touched, sorted, and the sibling hashes the walk to the root cannot
//! compute from them, in the order [`roots`] consumes them. The same
//! siblings give the root before the step (from the old leaves) and after it
//! (from the new ones).

use alloc::{vec, vec::Vec};

use sha2::digest::generic_array::GenericArray;

use crate::memory::{Line, LINE_SIZE};

/// A 32-byte hash.
pub type Hash = [u8; 32];

/// Depth of the cache's tree: 4,194,304 lines.
pub const CACHE_DEPTH: u32 = 22;
/// Depth of the scratchpad's tree: 32,768 lines.
pub const SCRATCHPAD_DEPTH: u32 = 15;
const MAX_DEPTH: usize = CACHE_DEPTH as usize;

const _: () =
    assert!(1 << CACHE_DEPTH == crate::memory::CACHE_LINES && 1 << SCRATCHPAD_DEPTH == crate::memory::SCRATCHPAD_LINES);

/// SHA-256's initial state.
const SHA256_IV: [u32; 8] =
    [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

/// SHA-256's compression function, for constants computed at compile time.
/// At run time [`compress`] uses `sha2`'s (accelerated in the guest).
const fn compress_const(state: [u32; 8], block: &[u8; 64]) -> [u32; 8] {
    let mut w = [0u32; 64];
    let mut i = 0;
    while i < 16 {
        w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        i += 1;
    }
    while i < 64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        i += 1;
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
    i = 0;
    while i < 64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        i += 1;
    }
    [
        state[0].wrapping_add(a),
        state[1].wrapping_add(b),
        state[2].wrapping_add(c),
        state[3].wrapping_add(d),
        state[4].wrapping_add(e),
        state[5].wrapping_add(f),
        state[6].wrapping_add(g),
        state[7].wrapping_add(h),
    ]
}

/// A 64-byte block holding `tag`, zero-padded.
const fn tag_block(tag: &[u8]) -> [u8; 64] {
    let mut b = [0u8; 64];
    let mut i = 0;
    while i < tag.len() {
        b[i] = tag[i];
        i += 1;
    }
    b
}

/// The initial state of leaf hashes.
pub const LEAF_IV: [u32; 8] = compress_const(SHA256_IV, &tag_block(b"zXMR RandomX Merkle leaf v1"));
/// The initial state of inner-node hashes.
pub const NODE_IV: [u32; 8] = compress_const(SHA256_IV, &tag_block(b"zXMR RandomX Merkle node v1"));

const fn state_bytes(s: &[u32; 8]) -> Hash {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        let b = s[i].to_be_bytes();
        out[4 * i] = b[0];
        out[4 * i + 1] = b[1];
        out[4 * i + 2] = b[2];
        out[4 * i + 3] = b[3];
        i += 1;
    }
    out
}

const fn node_const(l: &Hash, r: &Hash) -> Hash {
    let mut block = [0u8; 64];
    let mut i = 0;
    while i < 32 {
        block[i] = l[i];
        block[32 + i] = r[i];
        i += 1;
    }
    state_bytes(&compress_const(NODE_IV, &block))
}

const fn empty_roots() -> [Hash; MAX_DEPTH + 1] {
    let mut out = [[0u8; 32]; MAX_DEPTH + 1];
    out[0] = state_bytes(&compress_const(LEAF_IV, &[0u8; 64]));
    let mut d = 1;
    while d <= MAX_DEPTH {
        out[d] = node_const(&out[d - 1], &out[d - 1]);
        d += 1;
    }
    out
}

/// `EMPTY[d]`: the root of a tree of depth `d` over zero lines.
const EMPTY: [Hash; MAX_DEPTH + 1] = empty_roots();

/// The root of a tree of depth `depth` (at most [`CACHE_DEPTH`]) whose lines
/// are all zero.
pub const fn empty_root(depth: u32) -> Hash {
    EMPTY[depth as usize]
}

fn compress(iv: &[u32; 8], block: &[u8; 64]) -> Hash {
    let mut s = *iv;
    sha2::compress256(&mut s, core::slice::from_ref(GenericArray::from_slice(block)));
    state_bytes(&s)
}

/// The leaf hash of a line.
pub fn leaf(line: &Line) -> Hash {
    compress(&LEAF_IV, line)
}

/// The inner node over two children.
pub fn node(left: &Hash, right: &Hash) -> Hash {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(left);
    block[32..].copy_from_slice(right);
    compress(&NODE_IV, &block)
}

/// A leaf a step touched, for [`roots`]: its index, its hash before the step
/// and, if the step changed it, after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Touched {
    /// The line's index in its region.
    pub index: u32,
    /// The leaf hash before the step.
    pub old: Hash,
    /// The leaf hash after the step, if it was written.
    pub new: Option<Hash>,
}

/// The positions `(level, index)` of the siblings a multiproof of the sorted,
/// distinct leaf `indices` carries, in order (level 0 is the leaves). A
/// sibling is carried when the walk up cannot compute it from the touched
/// leaves.
pub fn sibling_positions(depth: u32, indices: &[u32]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut level: Vec<u32> = indices.to_vec();
    for l in 0..depth {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let idx = level[i];
            if idx & 1 == 0 && level.get(i + 1) == Some(&(idx + 1)) {
                i += 2;
            } else {
                out.push((l, idx ^ 1));
                i += 1;
            }
            next.push(idx >> 1);
        }
        level = next;
    }
    out
}

/// The roots before and after a step, from the leaves it touched (sorted by
/// index, distinct, each below `2^depth`) and the multiproof's `siblings`
/// ([`sibling_positions`] order). `None` if the sibling count is wrong or
/// the leaves are not sorted and in range.
pub fn roots(depth: u32, leaves: &[Touched], siblings: &[Hash]) -> Option<(Hash, Hash)> {
    if leaves.is_empty() || leaves.windows(2).any(|w| w[0].index >= w[1].index) || leaves.last()?.index >> depth != 0 {
        return None;
    }
    let mut level: Vec<(u32, Hash, Option<Hash>)> = leaves.iter().map(|t| (t.index, t.old, t.new)).collect();
    let mut sib = siblings.iter();
    for _ in 0..depth {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let (idx, o, n) = level[i];
            let (left, right) = if idx & 1 == 0 && level.get(i + 1).is_some_and(|x| x.0 == idx + 1) {
                let (_, o2, n2) = level[i + 1];
                i += 2;
                ((o, n), (o2, n2))
            } else {
                let s = (*sib.next()?, None);
                i += 1;
                if idx & 1 == 0 {
                    ((o, n), s)
                } else {
                    (s, (o, n))
                }
            };
            let old = node(&left.0, &right.0);
            let new = match (left.1, right.1) {
                (None, None) => None,
                (l, r) => Some(node(&l.unwrap_or(left.0), &r.unwrap_or(right.0))),
            };
            next.push((idx >> 1, old, new));
        }
        level = next;
    }
    if sib.next().is_some() {
        return None;
    }
    let (_, old, new) = level[0];
    Some((old, new.unwrap_or(old)))
}

/// A whole tree, kept by whoever holds the region in full (the prover). The
/// region's bytes are kept apart; writes only mark lines dirty, and
/// [`MerkleTree::flush`] rehashes them when a root or proof is wanted.
#[derive(Clone)]
pub struct MerkleTree {
    depth: u32,
    /// Heap layout: node 1 is the root, the leaves are `2^depth ..`.
    nodes: Vec<Hash>,
    dirty: Vec<u32>,
    all_dirty: bool,
}

impl MerkleTree {
    /// The tree of a zeroed region.
    pub fn empty(depth: u32) -> Self {
        let mut nodes = vec![[0u8; 32]; 2 << depth];
        for level in 0..=depth {
            let start = 1usize << (depth - level);
            nodes[start..2 * start].fill(empty_root(level));
        }
        Self { depth, nodes, dirty: Vec::new(), all_dirty: false }
    }

    /// The tree of `data`, `2^depth` lines, built when first flushed.
    pub fn stale(depth: u32) -> Self {
        Self { depth, nodes: vec![[0u8; 32]; 2 << depth], dirty: Vec::new(), all_dirty: true }
    }

    /// The tree's depth.
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Mark line `index` as changed.
    pub fn mark(&mut self, index: u32) {
        if self.all_dirty {
            return;
        }
        self.dirty.push(index);
        if self.dirty.len() > (1usize << self.depth) / 4 {
            self.all_dirty = true;
            self.dirty = Vec::new();
        }
    }

    /// Mark every line as changed.
    pub fn mark_all(&mut self) {
        self.all_dirty = true;
        self.dirty = Vec::new();
    }

    /// Whether every change has been hashed in.
    pub fn is_clean(&self) -> bool {
        !self.all_dirty && self.dirty.is_empty()
    }

    /// Rehash the lines changed since the last flush, from the region's
    /// bytes.
    pub fn flush(&mut self, data: &[u8]) {
        let leaves = 1usize << self.depth;
        assert_eq!(data.len(), leaves * LINE_SIZE, "region size");
        if self.all_dirty {
            for (i, line) in data.as_chunks::<LINE_SIZE>().0.iter().enumerate() {
                self.nodes[leaves + i] = leaf(line);
            }
            for i in (1..leaves).rev() {
                self.nodes[i] = node(&self.nodes[2 * i], &self.nodes[2 * i + 1]);
            }
            self.all_dirty = false;
            return;
        }
        if self.dirty.is_empty() {
            return;
        }
        let mut level = core::mem::take(&mut self.dirty);
        level.sort_unstable();
        level.dedup();
        for &i in &level {
            let at = i as usize * LINE_SIZE;
            self.nodes[leaves + i as usize] = leaf(data[at..at + LINE_SIZE].try_into().expect("64"));
        }
        let mut start = leaves;
        while start > 1 {
            for x in level.iter_mut() {
                *x >>= 1;
            }
            level.dedup();
            start >>= 1;
            for &i in &level {
                let p = start + i as usize;
                self.nodes[p] = node(&self.nodes[2 * p], &self.nodes[2 * p + 1]);
            }
        }
    }

    /// The root. The tree must be clean.
    pub fn root(&self) -> Hash {
        assert!(self.is_clean(), "flush the tree first");
        self.nodes[1]
    }

    /// The node at `level` (0: leaves) and `index`. The tree must be clean.
    pub fn node(&self, level: u32, index: u32) -> Hash {
        debug_assert!(self.is_clean());
        self.nodes[(1usize << (self.depth - level)) + index as usize]
    }

    /// The multiproof siblings of the sorted, distinct leaf `indices`. The
    /// tree must be clean.
    pub fn siblings(&self, indices: &[u32]) -> Vec<Hash> {
        assert!(self.is_clean(), "flush the tree first");
        sibling_positions(self.depth, indices).into_iter().map(|(l, i)| self.node(l, i)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_const_compression_is_sha256s() {
        let block: [u8; 64] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let mut s = SHA256_IV;
        sha2::compress256(&mut s, core::slice::from_ref(GenericArray::from_slice(&block)));
        assert_eq!(compress_const(SHA256_IV, &block), s);
        assert_eq!(leaf(&[0; 64]), empty_root(0));
        assert_eq!(node(&empty_root(3), &empty_root(3)), empty_root(4));
    }

    #[test]
    fn multiproofs_give_both_roots() {
        let depth = 6;
        let mut data = vec![0u8; LINE_SIZE << depth];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * 31 % 251) as u8;
        }
        let mut tree = MerkleTree::stale(depth);
        tree.flush(&data);
        for set in [&[0u32][..], &[63], &[1, 2], &[2, 3], &[0, 1, 2, 3, 4, 5, 6, 7], &[5, 9, 10, 11, 40, 63]] {
            let siblings = tree.siblings(set);
            let mut after = data.clone();
            let mut touched = Vec::new();
            for (k, &i) in set.iter().enumerate() {
                let at = i as usize * LINE_SIZE;
                let old = leaf(data[at..at + 64].try_into().unwrap());
                let new = (k % 2 == 0).then(|| {
                    after[at] ^= 0xff;
                    leaf(after[at..at + 64].try_into().unwrap())
                });
                touched.push(Touched { index: i, old, new });
            }
            let (old, new) = roots(depth, &touched, &siblings).unwrap();
            assert_eq!(old, tree.root());
            let mut t2 = tree.clone();
            for &i in set {
                t2.mark(i);
            }
            t2.flush(&after);
            assert_eq!(new, t2.root());
            let mut full = MerkleTree::stale(depth);
            full.flush(&after);
            assert_eq!(new, full.root());
            // A sibling short, or one too many, fails.
            assert!(roots(depth, &touched, &siblings[..siblings.len() - 1]).is_none());
            let mut more = siblings.clone();
            more.push([0; 32]);
            assert!(roots(depth, &touched, &more).is_none());
        }
        assert_eq!(MerkleTree::empty(depth).root(), empty_root(depth));
    }
}
