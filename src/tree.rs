//! Merkle Tree Hash (MTH) over an ordered list of leaves.
//!
//! This is the reference recursive formulation from RFC 6962 §2.1, chosen for
//! auditability over speed: it reads the way the spec reads. `Log` keeps the
//! leaf hashes in memory and recomputes roots on demand, which is O(n) per
//! root. See `docs/DESIGN.md` for the incremental alternative.

use crate::hash::{empty_root, node_hash, Hash};

/// Largest power of two strictly less than `n`. Requires `n > 1`.
pub(crate) fn split_point(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle Tree Hash over `leaves` (which are already leaf hashes).
///
/// ```text
/// MTH({})     = SHA-256("")
/// MTH({d0})   = d0
/// MTH(D[n])   = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))
/// ```
/// where `k` is the largest power of two smaller than `n`.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let k = split_point(n);
            node_hash(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::leaf_hash;

    #[test]
    fn split_point_is_largest_power_of_two_below_n() {
        assert_eq!(split_point(2), 1);
        assert_eq!(split_point(3), 2);
        assert_eq!(split_point(4), 2);
        assert_eq!(split_point(5), 4);
        assert_eq!(split_point(8), 4);
        assert_eq!(split_point(9), 8);
    }

    #[test]
    fn single_leaf_root_is_the_leaf() {
        let l = leaf_hash(b"only");
        assert_eq!(merkle_root(&[l]), l);
    }

    #[test]
    fn root_is_order_sensitive() {
        let a = leaf_hash(b"a");
        let b = leaf_hash(b"b");
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }

    #[test]
    fn two_leaf_root_is_explicit_node() {
        let a = leaf_hash(b"a");
        let b = leaf_hash(b"b");
        assert_eq!(merkle_root(&[a, b]), node_hash(&a, &b));
    }
}
