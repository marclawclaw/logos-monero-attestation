//! Monero's transaction tree (`tree_hash`) and branches through it.
//!
//! The tree is unbalanced: with `n` leaves, the last `2(n - p)` leaves (where
//! `p` is the largest power of two below `n`) are first paired, then the
//! resulting `p` nodes form a perfect binary tree. A leaf and an inner node are
//! not distinguished, so a branch only means something together with the
//! number of leaves, which the block hash commits to.

use alloc::vec::Vec;

use crate::{util::keccak256, Hash};

fn pair(left: &Hash, right: &Hash) -> Hash {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    keccak256(buf)
}

/// `(low, start)`: the size of the perfect tree and the first leaf that is paired off.
fn shape(count: u64) -> (u64, u64) {
    let low = if count.is_power_of_two() { count / 2 } else { 1 << (63 - count.leading_zeros()) };
    let overage = count - low;
    (low, low - overage)
}

/// The root of the tree over `leaves` (`None` if empty).
pub fn root(leaves: &[Hash]) -> Option<Hash> {
    monero_oxide::merkle::merkle_root(leaves.to_vec())
}

/// The branch from leaf `index` to the root, lowest sibling first.
pub fn branch(leaves: &[Hash], index: usize) -> Option<Vec<Hash>> {
    let count = leaves.len() as u64;
    if index >= leaves.len() {
        return None;
    }
    if count == 1 {
        return Some(Vec::new());
    }
    let (low, start) = shape(count);
    let start = start as usize;
    let mut out = Vec::new();
    // Level 0: pair off the tail.
    let mut level: Vec<Hash> = leaves[..start].to_vec();
    for i in (start..leaves.len()).step_by(2) {
        level.push(pair(&leaves[i], &leaves[i + 1]));
    }
    let mut pos = index;
    if index >= start {
        out.push(leaves[start + ((index - start) ^ 1)]);
        pos = start + (index - start) / 2;
    }
    debug_assert_eq!(level.len() as u64, low);
    while level.len() > 1 {
        out.push(level[pos ^ 1]);
        level = level.chunks(2).map(|c| pair(&c[0], &c[1])).collect();
        pos /= 2;
    }
    Some(out)
}

/// Recompute the root from `leaf`, its `index`, the leaf `count` and its branch.
///
/// Returns `None` if the branch length does not fit `index` and `count`.
pub fn root_from_branch(leaf: &Hash, index: u64, count: u64, branch: &[Hash]) -> Option<Hash> {
    if index >= count {
        return None;
    }
    if count == 1 {
        return branch.is_empty().then_some(*leaf);
    }
    let (low, start) = shape(count);
    let mut siblings = branch.iter();
    let mut node = *leaf;
    let mut pos = index;
    if index >= start {
        let sib = siblings.next()?;
        node = if (index - start).is_multiple_of(2) { pair(&node, sib) } else { pair(sib, &node) };
        pos = start + (index - start) / 2;
    }
    let mut size = low;
    while size > 1 {
        let sib = siblings.next()?;
        node = if pos.is_multiple_of(2) { pair(&node, sib) } else { pair(sib, &node) };
        pos /= 2;
        size /= 2;
    }
    siblings.next().is_none().then_some(node)
}
