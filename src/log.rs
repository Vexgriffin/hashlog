//! File-backed append-only log.
//!
//! On-disk format is one file, `entries.log`, holding length-prefixed records:
//!
//! ```text
//! ┌────────────────┬──────────────────┐
//! │ len: u32 (BE)  │ payload: len × u8│   ×N
//! └────────────────┴──────────────────┘
//! ```
//!
//! No index, no header, no tree on disk. The tree is derived state and is
//! rebuilt on open, so a corrupted index can never disagree with the entries —
//! there is only one source of truth. The cost is O(n) startup; see
//! `docs/DESIGN.md` for when that stops being acceptable.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use crate::hash::{leaf_hash, Hash};
use crate::proof::{consistency_proof, inclusion_proof};
use crate::tree::merkle_root;
use crate::Error;

const ENTRIES_FILE: &str = "entries.log";

/// Maximum accepted record size (16 MiB).
///
/// A length prefix read from disk is attacker-controlled if the file is: an
/// unbounded `len` would have us allocate whatever it says. Bound it.
const MAX_RECORD: u32 = 16 * 1024 * 1024;

/// A tree head: the log's size and root at a point in time.
///
/// This is what you publish, gossip, or countersign. Two observers holding
/// different checkpoints can use a consistency proof to detect a split view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Number of entries the log held.
    pub size: usize,
    /// Merkle root over those entries.
    pub root: Hash,
}

/// An append-only, tamper-evident log.
pub struct Log {
    dir: PathBuf,
    entries: Vec<Vec<u8>>,
    leaves: Vec<Hash>,
}

/// Deliberately not derived: a derived `Debug` would spill every entry's
/// payload into panic messages, test output and any `tracing` span that
/// formats a `Log`. Audit logs are exactly the place that ends badly.
impl std::fmt::Debug for Log {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Log")
            .field("dir", &self.dir)
            .field("size", &self.entries.len())
            .field("root", &crate::hash::to_hex(&self.root()))
            .finish_non_exhaustive()
    }
}

impl Log {
    /// Open the log in `dir`, creating the directory and file if absent.
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, Error> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;

        let path = dir.join(ENTRIES_FILE);
        let entries = if path.exists() {
            read_records(&path)?
        } else {
            File::create(&path)?;
            Vec::new()
        };

        let leaves = entries.iter().map(|e| leaf_hash(e)).collect();
        Ok(Log {
            dir,
            entries,
            leaves,
        })
    }

    /// Append an entry, returning its index.
    ///
    /// The write is flushed and `fsync`ed before the in-memory state is
    /// updated, so a crash can lose the append but cannot leave memory
    /// claiming an entry the file does not have.
    pub fn append(&mut self, data: &[u8]) -> Result<usize, Error> {
        if data.len() as u64 > MAX_RECORD as u64 {
            return Err(Error::RecordTooLarge(data.len()));
        }

        let mut f = BufWriter::new(
            OpenOptions::new()
                .append(true)
                .create(true)
                .open(self.dir.join(ENTRIES_FILE))?,
        );
        f.write_all(&(data.len() as u32).to_be_bytes())?;
        f.write_all(data)?;
        f.flush()?;
        f.into_inner().map_err(|e| e.into_error())?.sync_data()?;

        self.entries.push(data.to_vec());
        self.leaves.push(leaf_hash(data));
        Ok(self.entries.len() - 1)
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the log holds no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current Merkle root.
    pub fn root(&self) -> Hash {
        merkle_root(&self.leaves)
    }

    /// Current checkpoint (size + root).
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            size: self.len(),
            root: self.root(),
        }
    }

    /// Root the log had when it held `size` entries.
    pub fn root_at(&self, size: usize) -> Result<Hash, Error> {
        if size > self.leaves.len() {
            return Err(Error::IndexOutOfRange {
                index: size,
                size: self.leaves.len(),
            });
        }
        Ok(merkle_root(&self.leaves[..size]))
    }

    /// Entry payload at `index`.
    pub fn entry(&self, index: usize) -> Result<&[u8], Error> {
        self.entries
            .get(index)
            .map(|v| v.as_slice())
            .ok_or(Error::IndexOutOfRange {
                index,
                size: self.entries.len(),
            })
    }

    /// Leaf hashes, in order.
    pub fn leaves(&self) -> &[Hash] {
        &self.leaves
    }

    /// Inclusion proof for `index` against the current root.
    pub fn inclusion_proof(&self, index: usize) -> Result<Vec<Hash>, Error> {
        inclusion_proof(&self.leaves, index)
    }

    /// Consistency proof from a past size `m` to the current size.
    pub fn consistency_proof(&self, m: usize) -> Result<Vec<Hash>, Error> {
        consistency_proof(&self.leaves, m)
    }
}

/// Read all length-prefixed records from `path`.
fn read_records(path: &Path) -> Result<Vec<Vec<u8>>, Error> {
    let mut r = BufReader::new(File::open(path)?);
    let mut out = Vec::new();
    let mut len_buf = [0u8; 4];

    loop {
        match r.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }

        let len = u32::from_be_bytes(len_buf);
        if len > MAX_RECORD {
            return Err(Error::Corrupt(format!(
                "record {} declares {} bytes, over the {} byte limit",
                out.len(),
                len,
                MAX_RECORD
            )));
        }

        let mut buf = vec![0u8; len as usize];
        r.read_exact(&mut buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::Corrupt(format!(
                    "record {} is truncated: declared {} bytes",
                    out.len(),
                    len
                ))
            } else {
                Error::Io(e)
            }
        })?;
        out.push(buf);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::{verify_consistency, verify_inclusion};

    fn tmpdir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "hashlog-test-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn empty_log_has_empty_root() {
        let d = tmpdir("empty");
        let log = Log::open(&d).unwrap();
        assert_eq!(log.len(), 0);
        assert!(log.is_empty());
        assert_eq!(log.root(), crate::hash::empty_root());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn entries_survive_reopen() {
        let d = tmpdir("reopen");
        let root_before;
        {
            let mut log = Log::open(&d).unwrap();
            log.append(b"alpha").unwrap();
            log.append(b"").unwrap(); // empty payload is a valid entry
            log.append(b"gamma").unwrap();
            root_before = log.root();
        }
        let log = Log::open(&d).unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log.entry(0).unwrap(), b"alpha");
        assert_eq!(log.entry(1).unwrap(), b"");
        assert_eq!(log.entry(2).unwrap(), b"gamma");
        assert_eq!(log.root(), root_before);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn proofs_verify_against_the_log() {
        let d = tmpdir("proofs");
        let mut log = Log::open(&d).unwrap();
        for i in 0..17 {
            log.append(format!("entry {i}").as_bytes()).unwrap();
        }

        let root = log.root();
        for i in 0..log.len() {
            let pf = log.inclusion_proof(i).unwrap();
            let leaf = leaf_hash(log.entry(i).unwrap());
            assert!(verify_inclusion(&leaf, i, log.len(), &pf, &root));
        }

        for m in 1..=log.len() {
            let old = log.root_at(m).unwrap();
            let pf = log.consistency_proof(m).unwrap();
            assert!(verify_consistency(m, log.len(), &pf, &old, &root));
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn truncated_file_is_reported_as_corrupt() {
        let d = tmpdir("truncated");
        {
            let mut log = Log::open(&d).unwrap();
            log.append(b"a long enough entry to truncate").unwrap();
        }
        // Chop the last 8 bytes off the payload.
        let path = d.join(ENTRIES_FILE);
        let len = std::fs::metadata(&path).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len - 8)
            .unwrap();

        match Log::open(&d) {
            Err(Error::Corrupt(msg)) => assert!(msg.contains("truncated")),
            other => panic!("expected Corrupt, got {other:?}"),
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn oversized_length_prefix_is_rejected() {
        let d = tmpdir("oversized");
        std::fs::create_dir_all(&d).unwrap();
        // Claim a 4 GiB record in 4 bytes of file.
        std::fs::write(d.join(ENTRIES_FILE), [0xff, 0xff, 0xff, 0xff]).unwrap();
        match Log::open(&d) {
            Err(Error::Corrupt(msg)) => assert!(msg.contains("limit")),
            other => panic!("expected Corrupt, got {other:?}"),
        }
        std::fs::remove_dir_all(&d).ok();
    }
}
