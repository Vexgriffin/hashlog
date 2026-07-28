//! Tamper-evident append-only log with Merkle inclusion and consistency proofs.
//!
//! `hashlog` implements the Merkle tree construction from
//! [RFC 6962](https://datatracker.ietf.org/doc/html/rfc6962) (Certificate
//! Transparency). An append-only log gives you two guarantees that an ordinary
//! database table does not:
//!
//! * anyone holding a root hash can be shown, in O(log n) hashes, that a given
//!   entry is in the log — without being given the log;
//! * anyone holding an *old* root can be shown, again in O(log n), that the
//!   current log still contains their prefix unmodified. Editing or reordering
//!   any past entry makes that proof impossible to produce.
//!
//! It is *tamper-evident*, not tamper-proof: nothing here stops a writer with
//! disk access from rewriting the file. What it guarantees is that they cannot
//! do so without invalidating every root anyone else has already seen.
//!
//! # Example
//!
//! ```no_run
//! use hashlog::{Log, verify_inclusion, leaf_hash};
//!
//! let mut log = Log::open("./audit")?;
//! let idx = log.append(b"user=alice action=transfer amount=500")?;
//!
//! let root = log.root();
//! let proof = log.inclusion_proof(idx)?;
//! let leaf = leaf_hash(log.entry(idx)?);
//!
//! assert!(verify_inclusion(&leaf, idx, log.len(), &proof, &root));
//! # Ok::<(), hashlog::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod hash;
pub mod log;
pub mod proof;
pub mod tree;

pub use hash::{empty_root, from_hex, leaf_hash, node_hash, to_hex, Hash, HASH_LEN};
pub use log::{Checkpoint, Log};
pub use proof::{consistency_proof, inclusion_proof, verify_consistency, verify_inclusion};
pub use tree::merkle_root;

use std::fmt;

/// Errors returned by this crate.
#[derive(Debug)]
pub enum Error {
    /// An index or size exceeded the log.
    IndexOutOfRange {
        /// The offending index or size.
        index: usize,
        /// The log's actual size.
        size: usize,
    },
    /// A consistency proof was requested for an impossible size pair.
    BadConsistencyRange {
        /// Requested earlier size.
        first: usize,
        /// Requested later size.
        second: usize,
    },
    /// A record exceeded the maximum accepted size.
    RecordTooLarge(usize),
    /// The on-disk log could not be parsed.
    Corrupt(String),
    /// A hex string was malformed or the wrong length.
    BadHex,
    /// Underlying I/O failure.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::IndexOutOfRange { index, size } => {
                write!(f, "index {index} out of range for log of size {size}")
            }
            Error::BadConsistencyRange { first, second } => write!(
                f,
                "cannot prove consistency from size {first} to size {second}"
            ),
            Error::RecordTooLarge(n) => write!(f, "record of {n} bytes exceeds the size limit"),
            Error::Corrupt(msg) => write!(f, "log is corrupt: {msg}"),
            Error::BadHex => write!(f, "expected 64 hex characters"),
            Error::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
