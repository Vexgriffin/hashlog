//! Property-based tests.
//!
//! The unit tests check specific cases. These check invariants over arbitrary
//! logs, which is what actually catches the off-by-one at tree sizes like 5 or
//! 13 where the RFC 6962 split lands unevenly.
//!
//! Note that proof *generation* is recursive and proof *verification* is
//! iterative, so these tests cross-check two independent implementations of
//! the same structure rather than confirming one implementation agrees with
//! itself.

use hashlog::{
    consistency_proof, inclusion_proof, leaf_hash, merkle_root, verify_consistency,
    verify_inclusion, Hash,
};
use proptest::prelude::*;

/// Arbitrary non-empty logs, capped at 64 entries to keep the O(n log n)
/// proof-for-every-index tests fast.
fn log_strategy() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 1..64)
}

fn leaves_of(entries: &[Vec<u8>]) -> Vec<Hash> {
    entries.iter().map(|e| leaf_hash(e)).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    /// Every entry in every log has a verifiable inclusion proof.
    #[test]
    fn every_entry_proves_inclusion(entries in log_strategy()) {
        let leaves = leaves_of(&entries);
        let root = merkle_root(&leaves);
        let n = leaves.len();

        for (m, leaf) in leaves.iter().enumerate() {
            let proof = inclusion_proof(&leaves, m).unwrap();
            prop_assert!(verify_inclusion(leaf, m, n, &proof, &root));
            // Proof length is bounded by tree depth.
            prop_assert!(proof.len() <= 64 - (n as u64).leading_zeros() as usize);
        }
    }

    /// A proof for entry i must not verify entry j.
    #[test]
    fn proofs_do_not_transfer_between_entries(entries in log_strategy()) {
        let leaves = leaves_of(&entries);
        // Distinct payloads only, or two equal entries legitimately share a leaf.
        prop_assume!({
            let mut s: Vec<&Vec<u8>> = entries.iter().collect();
            s.sort();
            s.dedup();
            s.len() == entries.len()
        });

        let root = merkle_root(&leaves);
        let n = leaves.len();
        prop_assume!(n >= 2);

        let proof = inclusion_proof(&leaves, 0).unwrap();
        for (m, leaf) in leaves.iter().enumerate().skip(1) {
            prop_assert!(!verify_inclusion(leaf, m, n, &proof, &root));
        }
    }

    /// Mutating any entry changes the root.
    #[test]
    fn tampering_changes_the_root(entries in log_strategy(), idx in 0usize..64) {
        let n = entries.len();
        let idx = idx % n;

        let before = merkle_root(&leaves_of(&entries));

        let mut tampered = entries.clone();
        tampered[idx].push(0xff);
        let after = merkle_root(&leaves_of(&tampered));

        prop_assert_ne!(before, after);
    }

    /// Reordering a log changes the root: the structure is a sequence, not a set.
    #[test]
    fn reordering_changes_the_root(entries in log_strategy()) {
        prop_assume!(entries.len() >= 2);
        prop_assume!(entries[0] != entries[entries.len() - 1]);

        let before = merkle_root(&leaves_of(&entries));
        let mut swapped = entries.clone();
        let last = swapped.len() - 1;
        swapped.swap(0, last);
        let after = merkle_root(&leaves_of(&swapped));

        prop_assert_ne!(before, after);
    }

    /// Every prefix of every log is provably consistent with the whole.
    #[test]
    fn every_prefix_proves_consistent(entries in log_strategy()) {
        let leaves = leaves_of(&entries);
        let n = leaves.len();
        let new_root = merkle_root(&leaves);

        for m in 1..=n {
            let old_root = merkle_root(&leaves[..m]);
            let proof = consistency_proof(&leaves, m).unwrap();
            prop_assert!(
                verify_consistency(m, n, &proof, &old_root, &new_root),
                "m={} n={}", m, n
            );
        }
    }

    /// A log whose history was rewritten cannot produce a consistency proof
    /// against the root observed before the rewrite. This is the property the
    /// whole crate exists to provide.
    #[test]
    fn rewritten_history_cannot_prove_consistency(
        entries in log_strategy(),
        target in 0usize..64,
    ) {
        let n = entries.len();
        prop_assume!(n >= 2);

        // Pick an entry inside a proper prefix and rewrite it.
        let m = 1 + (target % (n - 1)); // 1..n-1, so m < n
        let target = target % m;

        let honest_old_root = merkle_root(&leaves_of(&entries[..m]));

        let mut tampered = entries.clone();
        tampered[target].push(0xff);
        let tampered_leaves = leaves_of(&tampered);
        let tampered_new_root = merkle_root(&tampered_leaves);

        let proof = consistency_proof(&tampered_leaves, m).unwrap();
        prop_assert!(
            !verify_consistency(m, n, &proof, &honest_old_root, &tampered_new_root)
        );
    }

    /// Truncating the log is equally detectable.
    #[test]
    fn truncation_cannot_prove_consistency(entries in log_strategy()) {
        let n = entries.len();
        prop_assume!(n >= 3);

        let leaves = leaves_of(&entries);
        let full_root = merkle_root(&leaves);

        // Drop the last entry and try to pass the shortened log off as the
        // tree of size n.
        let short = &leaves[..n - 1];
        let short_root = merkle_root(short);
        prop_assume!(short_root != full_root);

        let proof = consistency_proof(short, n - 2).unwrap();
        let old_root = merkle_root(&leaves[..n - 2]);

        prop_assert!(!verify_consistency(n - 2, n, &proof, &old_root, &full_root));
    }

    /// Garbage proofs are rejected rather than accepted or panicking.
    #[test]
    fn junk_proofs_are_rejected(
        entries in log_strategy(),
        junk in prop::collection::vec(any::<[u8; 32]>(), 0..12),
    ) {
        let leaves = leaves_of(&entries);
        let n = leaves.len();
        let root = merkle_root(&leaves);

        let real = inclusion_proof(&leaves, 0).unwrap();
        prop_assume!(junk != real);

        prop_assert!(!verify_inclusion(&leaves[0], 0, n, &junk, &root));
    }

    /// Out-of-range indices are errors, never panics.
    #[test]
    fn out_of_range_is_an_error(entries in log_strategy(), extra in 0usize..1000) {
        let leaves = leaves_of(&entries);
        let n = leaves.len();

        prop_assert!(inclusion_proof(&leaves, n + extra).is_err());
        prop_assert!(consistency_proof(&leaves, n + 1 + extra).is_err());
        prop_assert!(consistency_proof(&leaves, 0).is_err());
    }
}
