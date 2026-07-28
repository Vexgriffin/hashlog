# Design notes

Why the crate is shaped the way it is, and what it deliberately does not do.

## Threat model

**Assumed adversary.** Someone with write access to the log's storage — a
compromised service account, a DBA, an operator acting under pressure, or an
attacker who has already achieved persistence. They want to edit, reorder,
backdate or delete entries and have the result look untouched.

**What is guaranteed.** They cannot do so without invalidating every root hash
anyone has already observed. Any verifier holding an older root can detect it
with a consistency proof, in `O(log n)` hashes.

**What is not guaranteed.**

- *Prevention.* The file is a file. This crate makes tampering evident, not
  impossible. Storage-level immutability (WORM media, object-lock buckets) is a
  separate and complementary control.
- *Detection without an external observer.* If the adversary controls the log
  **and** every copy of every root ever published, they can rewrite freely and
  reissue a consistent history. The guarantee is only as strong as the habit of
  publishing roots somewhere the log operator does not control. This is the
  single most common way transparency-log deployments are deployed wrong.
- *Confidentiality.* Entries are stored in the clear. A Merkle tree over
  ciphertext works exactly the same way; encrypt before you append if you need
  it.
- *Availability.* Nothing here prevents deleting the whole log. It only
  prevents deleting the whole log *quietly*.

## Why RFC 6962 rather than something simpler

A hash chain — `h_i = H(h_{i-1} ‖ entry_i)` — is the obvious first design and
is genuinely tamper-evident. It was rejected because:

- **Inclusion proofs cost `O(n)`.** Proving entry 12 of 10,000,000 is in the log
  means replaying the chain. With a Merkle tree it is 24 hashes.
- **There is no efficient consistency proof.** Given an old head and a new head,
  a chain gives no way to prove the old one is a prefix short of replaying
  everything in between. This is the operation an auditor performs most often.
- **RFC 6962 is a specified, deployed, independently-implemented standard.**
  Its test vectors and failure modes are public, and Certificate Transparency
  has stress-tested it at billions of entries. An ad-hoc scheme has none of
  that, and cryptographic structures are a bad place to be original.

The cost is a more intricate proof algorithm — hence the property tests.

## Why generation and verification are separate implementations

Proof generation follows the RFC's recursive definition (`PATH`, `SUBPROOF`).
Verification follows the RFC's iterative algorithm. It would be less code to
verify by regenerating the proof and comparing, and that would be **worthless**:
a bug in the shared code would validate itself.

Two independent implementations of the same structure, cross-checked by
property tests over arbitrary tree sizes, is the actual assurance argument here.
Most of the interesting bugs in Merkle implementations live at sizes where the
split point lands unevenly (5, 13, 17, 33), which is exactly what randomised
sizes find and hand-picked unit tests miss.

## Storage

```text
entries.log:  [ len: u32 BE ][ payload ] [ len: u32 BE ][ payload ] …
```

No header, no index, no persisted tree.

**Why no persisted tree.** A cached tree is a second source of truth that can
disagree with the entries. Under the threat model above, "the index says the
root is X" is worth nothing — an adversary editing entries would edit the index
too. Deriving the tree on open means the root is always a statement about the
bytes actually on disk.

**Why `fsync` before updating memory.** `append` flushes and `sync_data`s before
pushing to the in-memory vectors. A crash can therefore lose an append, but can
never leave the process serving a root that includes an entry the file does not
contain. Losing the tail is recoverable; lying about it is not.

**Why records are size-capped.** A length prefix read from disk is
attacker-controlled if the file is. An unbounded `len` is an allocate-what-I-say
primitive. 16 MiB, and a corrupt-file error past that.

## Known limits

**`O(n)` open and `O(n)` root.** Everything is recomputed from the leaves. On a
modern machine that is roughly a million entries per second, so the practical
ceiling is somewhere around 10⁷ entries before startup becomes annoying. The fix
is standard and deliberately deferred: cache the perfect-subtree roots
(the "fringe"), which makes append `O(log n)` amortised and root `O(log n)`.
Doing it before the reference implementation is tested would be optimising ahead
of correctness.

**Memory-resident entries.** All payloads are held in RAM. Storing leaf hashes
only, with payloads read on demand, is a small change and the right one for
large logs.

**Single-writer.** No file locking. Two processes appending concurrently will
interleave records and corrupt the file. Intended deployment is one writer; a
lock file or an append-only server is the fix.

## Roadmap

1. **Signed checkpoints.** A `Checkpoint` (size + root) is what you publish. It
   should carry an Ed25519 signature so a verifier can attribute a root to a
   log identity rather than trusting whoever handed it over. `Checkpoint`
   exists as a type for this reason.
2. **Incremental tree.** Fringe caching, as above.
3. **Witness / gossip protocol.** Split-view detection needs verifiers to
   compare roots with each other, not just with the log. This is where the
   guarantee stops being theoretical.
4. **`no_std` support.** The core hashing and verification have no reason to
   need `std`; only `Log` does.
