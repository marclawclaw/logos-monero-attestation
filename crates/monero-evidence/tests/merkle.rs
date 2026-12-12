//! Merkle branches against monero-oxide's `merkle_root`.

use monero_evidence::{merkle, Hash};

fn leaves(n: usize) -> Vec<Hash> {
    (0..n).map(|i| monero_oxide::primitives::keccak256((i as u64).to_le_bytes())).collect()
}

#[test]
fn every_branch_of_every_small_tree() {
    for n in 1..=70 {
        let l = leaves(n);
        let root = monero_oxide::merkle::merkle_root(l.clone()).unwrap();
        assert_eq!(merkle::root(&l), Some(root));
        for i in 0..n {
            let b = merkle::branch(&l, i).unwrap();
            assert_eq!(merkle::root_from_branch(&l[i], i as u64, n as u64, &b), Some(root), "n={n} i={i}");
            // The position is part of the claim. (The leaf count is not always:
            // a branch can fit two counts, which is why the block hash commits
            // to the count; see tests/mainnet.rs.)
            if n > 1 {
                let j = (i + 1) % n;
                assert_ne!(merkle::root_from_branch(&l[i], j as u64, n as u64, &b), Some(root));
            }
        }
        assert_eq!(merkle::branch(&l, n), None);
        assert_eq!(merkle::root_from_branch(&l[0], n as u64, n as u64, &[]), None);
    }
}

#[test]
fn branch_length_must_match() {
    let l = leaves(5);
    let mut b = merkle::branch(&l, 4).unwrap();
    b.push([0; 32]);
    assert_eq!(merkle::root_from_branch(&l[4], 4, 5, &b), None);
    b.truncate(1);
    assert_eq!(merkle::root_from_branch(&l[4], 4, 5, &b), None);
}
