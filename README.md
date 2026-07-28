# hashlog

Tamper-evident append-only log with Merkle inclusion and consistency proofs, implementing the tree construction from [RFC 6962](https://datatracker.ietf.org/doc/html/rfc6962) (Certificate Transparency).

An audit table in Postgres tells you what happened. It does not tell you whether someone with database access edited it afterwards. `hashlog` closes that gap: every entry commits to every entry before it, so rewriting history is possible but **not possible undetectably**.

```rust
use hashlog::{Log, leaf_hash, verify_inclusion};

let mut log = Log::open("./audit")?;
let idx = log.append(b"user=bob action=transfer amount=500")?;

let root  = log.root();
let proof = log.inclusion_proof(idx)?;

// Anyone holding just the root can verify this entry, without the log.
assert!(verify_inclusion(&leaf_hash(log.entry(idx)?), idx, log.len(), &proof, &root));
```

## What it gives you

**Inclusion proofs** — prove entry `i` is in the tree with root `R`, in `O(log n)` hashes, without handing over the log.

**Consistency proofs** — prove that the log of size `m` is an unmodified *prefix* of the log of size `n`. This is the property that catches a log operator who backdates or deletes an entry, and it's why a plain hash chain isn't sufficient: a chain proves ordering, but verifying it is `O(n)` and it offers no efficient proof that an old root is a prefix of a new one.

**A verifier that needs nothing but the numbers** — `hashlog verify` takes the leaf, index, size, root and proof as arguments and never touches the log directory. A verifier you have to trust the log to run is not a verifier.

Tamper-*evident*, not tamper-proof. Nothing here stops someone with disk access from rewriting `entries.log`. What it guarantees is that they cannot do it without invalidating every root anyone has already seen — so the guarantee is only as strong as your habit of publishing roots somewhere the log operator doesn't control.

## Install

```bash
cargo add hashlog                      # library
cargo install hashlog                  # CLI
```

Library-only, no CLI dependencies:

```toml
hashlog = { version = "0.1", default-features = false }
```

## CLI

```console
$ hashlog append -d ./audit "user=alice action=login"
$ hashlog append -d ./audit "user=bob action=transfer amount=500"
$ hashlog append -d ./audit "user=alice action=logout"

$ hashlog root -d ./audit
size  3
root  e09dc5abbf8741a154e1247cead852ea3461e60b2cc5a1f71d882d8116b46449

$ hashlog prove -d ./audit --index 1
leaf  1fce1cebf35dc66d075534d7c3383c483c16009ca22813c27da6365170e2a5c0
index 1
size  3
root  e09dc5abbf8741a154e1247cead852ea3461e60b2cc5a1f71d882d8116b46449
proof 3344d53f79e9605a9965eb1a36dcf7d3a3f5090cabf062efb41ae678246111d2
proof 65cdad1f32fc89505a26db9b49d84083148af2acb858e8325992283c7121ac98
```

Verifying the real entry, then the same proof against a forged amount:

```console
$ hashlog verify --entry "user=bob action=transfer amount=500" \
    --index 1 --size 3 --root e09dc5ab… --proof 3344d53f… 65cdad1f…
VERIFIED                                                          # exit 0

$ hashlog verify --entry "user=bob action=transfer amount=50000" \
    --index 1 --size 3 --root e09dc5ab… --proof 3344d53f… 65cdad1f…
FAILED                                                            # exit 1
```

Verify subcommands exit `0` on success and `1` on failure, so they drop into CI and monitoring without parsing stdout.

After two more appends, the earlier root is still provably a prefix:

```console
$ hashlog consistency -d ./audit --from 3
from     3
to       5
old-root e09dc5abbf8741a154e1247cead852ea3461e60b2cc5a1f71d882d8116b46449
new-root 19d6d46236262eb6180bb8318e0982eb1e2631a553d62f4a652b6e87176f7ce0
proof    65cdad1f…  1a96187b…  0969fc1c…  248f431d…
```

`old-root` is byte-identical to the root printed when the log held three entries. Had anything in that prefix been altered, no proof connecting the two roots could be produced.

## Design notes

Leaves are hashed `SHA-256(0x00 ‖ data)` and interior nodes `SHA-256(0x01 ‖ left ‖ right)`. The prefixes are load-bearing: without domain separation an attacker could present an interior node as a leaf, a second-preimage attack on the tree structure itself.

Proof **generation** uses the recursive formulation straight out of the RFC; proof **verification** uses the RFC's iterative algorithm. They are deliberately independent implementations — a bug shared between generator and verifier would happily verify itself. The property tests cross-check the two against each other.

The on-disk format is one file of length-prefixed records. No index, no tree on disk. The tree is derived state, rebuilt on open, so a stale index can never disagree with the entries — there is exactly one source of truth. The cost is `O(n)` startup; [`docs/DESIGN.md`](docs/DESIGN.md) covers when that stops being acceptable and what to do about it.

## Testing

30 tests: unit tests for specific cases, plus property tests over arbitrary logs up to 64 entries. The properties are the interesting part — they assert what the crate actually promises:

| Property | What it rules out |
|---|---|
| every entry proves inclusion | proofs that fail at awkward tree sizes (5, 13, 17…) |
| proofs don't transfer between entries | replaying one entry's proof for another |
| tampering changes the root | silent edits |
| reordering changes the root | resequencing history |
| every prefix proves consistent | false negatives in the consistency check |
| rewritten history can't prove consistency | **the core guarantee** |
| truncation can't prove consistency | quietly dropping recent entries |
| junk proofs are rejected | forged or malformed proofs, panics |

```bash
cargo test              # unit + property + doc tests
cargo clippy -- -D warnings
```

## Status

`0.1` — the proof algorithms are complete and tested against the RFC. Not yet audited by anyone but its author; the roadmap in `docs/DESIGN.md` covers signed checkpoints, incremental root computation, and witness gossip.

## License

MIT or Apache-2.0, at your option.
