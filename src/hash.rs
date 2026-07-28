//! Hashing primitives.
//!
//! Domain separation follows RFC 6962 §2.1: leaves are prefixed with `0x00`
//! and interior nodes with `0x01`. Without those prefixes an attacker could
//! present an interior node as if it were a leaf (a second-preimage attack on
//! the tree structure itself), so the prefixes are load-bearing, not decorative.

use sha2::{Digest, Sha256};

/// Length of a hash in bytes.
pub const HASH_LEN: usize = 32;

/// A SHA-256 digest.
pub type Hash = [u8; HASH_LEN];

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Merkle tree hash of the empty log: `SHA-256("")`.
pub fn empty_root() -> Hash {
    Sha256::digest([]).into()
}

/// Leaf hash: `SHA-256(0x00 || data)`.
pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([LEAF_PREFIX]);
    h.update(data);
    h.finalize().into()
}

/// Interior node hash: `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([NODE_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Render a hash as lowercase hex.
pub fn to_hex(h: &Hash) -> String {
    hex::encode(h)
}

/// Parse a lowercase-or-uppercase hex string into a hash.
pub fn from_hex(s: &str) -> Result<Hash, crate::Error> {
    let bytes = hex::decode(s.trim()).map_err(|_| crate::Error::BadHex)?;
    let arr: Hash = bytes.try_into().map_err(|_| crate::Error::BadHex)?;
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_root_matches_rfc6962() {
        // SHA-256 of the empty string.
        assert_eq!(
            to_hex(&empty_root()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn leaf_and_node_domains_are_separated() {
        // A leaf and a node over the same bytes must not collide.
        let a = leaf_hash(&[0u8; 64]);
        let b = node_hash(&[0u8; 32], &[0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn hex_roundtrip() {
        let h = leaf_hash(b"hello");
        assert_eq!(from_hex(&to_hex(&h)).unwrap(), h);
    }
}
