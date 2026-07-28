//! Inclusion and consistency proofs (RFC 6962 §2.1.1–2.1.3).
//!
//! Two questions a transparency log must answer without handing over the whole
//! log:
//!
//! * **Inclusion** — "is entry `m` really in the tree with root `R` of size `n`?"
//! * **Consistency** — "is the log of size `m` an unmodified prefix of the log
//!   of size `n`?" This is the property that catches a log operator who
//!   rewrites history, and it is the reason a hash chain alone is not enough:
//!   a chain proves order, but verifying it costs O(n) and it offers no
//!   efficient proof that an *old* root is a prefix of a *new* one.
//!
//! Proof generation is the recursive spec formulation. Verification is the
//! iterative algorithm from the RFC, which deliberately does *not* reuse the
//! generator — a bug shared by both sides would verify itself. The property
//! tests cross-check the two.

use crate::hash::{node_hash, Hash};
use crate::tree::{merkle_root, split_point};
use crate::Error;

/// Build an inclusion proof for leaf `m` in a tree of `leaves`.
pub fn inclusion_proof(leaves: &[Hash], m: usize) -> Result<Vec<Hash>, Error> {
    if m >= leaves.len() {
        return Err(Error::IndexOutOfRange {
            index: m,
            size: leaves.len(),
        });
    }
    Ok(path(leaves, m))
}

/// RFC 6962 `PATH(m, D[n])`.
fn path(leaves: &[Hash], m: usize) -> Vec<Hash> {
    let n = leaves.len();
    if n == 1 {
        return Vec::new();
    }
    let k = split_point(n);
    if m < k {
        let mut p = path(&leaves[..k], m);
        p.push(merkle_root(&leaves[k..]));
        p
    } else {
        let mut p = path(&leaves[k..], m - k);
        p.push(merkle_root(&leaves[..k]));
        p
    }
}

/// Verify that `leaf` is the entry at index `m` of a tree of size `n` with root `root`.
///
/// Returns `false` for every failure mode — malformed proof, wrong index,
/// tampered leaf, wrong root. Callers get a boolean because a verifier that
/// distinguishes failure causes leaks information to whoever is probing it.
pub fn verify_inclusion(leaf: &Hash, m: usize, n: usize, proof: &[Hash], root: &Hash) -> bool {
    if m >= n {
        return false;
    }
    let mut fnode = m;
    let mut snode = n - 1;
    let mut r = *leaf;

    for p in proof {
        if snode == 0 {
            // Proof is longer than the tree is deep.
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            while fnode != 0 && fnode & 1 == 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }

    snode == 0 && r == *root
}

/// Build a consistency proof between a tree of size `m` and the full `leaves` (size `n`).
///
/// `m` must satisfy `0 < m <= n`. When `m == n` the proof is empty: the two
/// roots are simply equal.
pub fn consistency_proof(leaves: &[Hash], m: usize) -> Result<Vec<Hash>, Error> {
    let n = leaves.len();
    if m == 0 || m > n {
        return Err(Error::BadConsistencyRange {
            first: m,
            second: n,
        });
    }
    if m == n {
        return Ok(Vec::new());
    }
    Ok(subproof(leaves, m, true))
}

/// RFC 6962 `SUBPROOF(m, D[n], b)`.
fn subproof(leaves: &[Hash], m: usize, b: bool) -> Vec<Hash> {
    let n = leaves.len();
    if m == n {
        // The subtree is entirely within the old tree. If it is the old tree's
        // own root the verifier already knows it (b = true), so omit it.
        return if b {
            Vec::new()
        } else {
            vec![merkle_root(leaves)]
        };
    }
    let k = split_point(n);
    if m <= k {
        let mut p = subproof(&leaves[..k], m, b);
        p.push(merkle_root(&leaves[k..]));
        p
    } else {
        let mut p = subproof(&leaves[k..], m - k, false);
        p.push(merkle_root(&leaves[..k]));
        p
    }
}

/// Verify that the tree of size `m` with root `old_root` is a prefix of the
/// tree of size `n` with root `new_root`.
pub fn verify_consistency(
    m: usize,
    n: usize,
    proof: &[Hash],
    old_root: &Hash,
    new_root: &Hash,
) -> bool {
    if m == 0 || m > n {
        return false;
    }
    if m == n {
        return proof.is_empty() && old_root == new_root;
    }
    if proof.is_empty() {
        return false;
    }

    // When m is an exact power of two the old root is a subtree root the
    // verifier already holds, so the generator omits it. Put it back.
    let mut p: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if m.is_power_of_two() {
        p.push(*old_root);
    }
    p.extend_from_slice(proof);

    let mut fnode = m - 1;
    let mut snode = n - 1;
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }

    let mut fr = p[0];
    let mut sr = p[0];

    for c in &p[1..] {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fnode != 0 && fnode & 1 == 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }

    snode == 0 && fr == *old_root && sr == *new_root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::leaf_hash;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n)
            .map(|i| leaf_hash(format!("entry-{i}").as_bytes()))
            .collect()
    }

    #[test]
    fn inclusion_holds_for_every_index() {
        for n in 1..=33 {
            let ls = leaves(n);
            let root = merkle_root(&ls);
            for m in 0..n {
                let pf = inclusion_proof(&ls, m).unwrap();
                assert!(
                    verify_inclusion(&ls[m], m, n, &pf, &root),
                    "n={n} m={m} failed"
                );
            }
        }
    }

    #[test]
    fn inclusion_rejects_wrong_index() {
        let ls = leaves(8);
        let root = merkle_root(&ls);
        let pf = inclusion_proof(&ls, 3).unwrap();
        assert!(!verify_inclusion(&ls[3], 4, 8, &pf, &root));
    }

    #[test]
    fn inclusion_rejects_tampered_leaf() {
        let ls = leaves(8);
        let root = merkle_root(&ls);
        let pf = inclusion_proof(&ls, 3).unwrap();
        let forged = leaf_hash(b"not the original entry");
        assert!(!verify_inclusion(&forged, 3, 8, &pf, &root));
    }

    #[test]
    fn inclusion_rejects_out_of_range() {
        let ls = leaves(4);
        assert!(inclusion_proof(&ls, 4).is_err());
    }

    #[test]
    fn consistency_holds_for_every_prefix() {
        for n in 1..=33 {
            let ls = leaves(n);
            let new_root = merkle_root(&ls);
            for m in 1..=n {
                let old_root = merkle_root(&ls[..m]);
                let pf = consistency_proof(&ls, m).unwrap();
                assert!(
                    verify_consistency(m, n, &pf, &old_root, &new_root),
                    "n={n} m={m} failed"
                );
            }
        }
    }

    #[test]
    fn consistency_rejects_rewritten_history() {
        // Build a log, then rewrite an early entry and re-extend it. The
        // consistency proof against the original prefix root must fail.
        let ls = leaves(8);
        let old_root = merkle_root(&ls[..4]);

        let mut tampered = ls.clone();
        tampered[1] = leaf_hash(b"backdated entry");
        let new_root = merkle_root(&tampered);

        let pf = consistency_proof(&tampered, 4).unwrap();
        assert!(!verify_consistency(4, 8, &pf, &old_root, &new_root));
    }

    #[test]
    fn consistency_rejects_bad_ranges() {
        let ls = leaves(4);
        assert!(consistency_proof(&ls, 0).is_err());
        assert!(consistency_proof(&ls, 5).is_err());
    }

    #[test]
    fn equal_sizes_need_equal_roots_and_empty_proof() {
        let ls = leaves(6);
        let r = merkle_root(&ls);
        assert!(verify_consistency(6, 6, &[], &r, &r));
        assert!(!verify_consistency(6, 6, &[r], &r, &r));

        let other = leaf_hash(b"different");
        assert!(!verify_consistency(6, 6, &[], &other, &r));
    }
}
