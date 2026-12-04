# verify-shards / hash-files

> **Status on `main`:** Standalone experimental crate retained for source inspection and manual
> CLI benchmarking only. Not wired into `src/appsec_review/` or `deploy/dagster/Dockerfile`.
> References to Python adapters below describe the prototype boundary preserved on
> `feat/rust-heavy-io-kernels` (`1f0cf4042d1d546acbc8d28578a2718f54ae219a`).


The initial calls to both protocol-1 commands take `{"count": N}` and read `inputs.jsonl` in a fresh private working
directory. These are computations, not publication or read grants. The Python adapter admits the
files; the commands never discover additional inputs. A failure invalidates the entire result.

* `hash-files`: each input is one absolute path encoded as a JSON string. At most eight workers
  stream the actual bytes and verify a stable regular-file identity. `hashes.jsonl` has one ordered
  `[sha256, [dev, ino, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec]]` per input.
* `verify-shards`: each input is one `Path.as_uri()` string without SQLite options. All listed
  shards are checked for relations and may supply entities; there is no caller-declared row count.
  The result contains `count` and `missing`: null or `[shard_ordinal, relation_id]`. SQLite reads
  are immutable and query-only. A disposable private B-tree spills only nonlocal endpoints, keyed
  by their full binary-collated identity with the first witness. No edge list or all-entity set is
  exchanged, cached, or resident in memory. On UTF-8 shards with binary text keys and covering
  source/target indexes, an ordered merge checks endpoints against the local entity primary key,
  seeking past sparse ranges. Repeated nonlocal endpoints spill once per shard with their least
  relation ID. Other layouts or mixed key storage classes use the original exact SQLite anti-join.
  Scratch disk exhaustion is an error, not partial closure.
* Graph verification may continue a non-null `missing` result in the **same private working
  directory** with `verify-shards {"endpoint_uri":"file:///..."}`. Python verifies publication
  before yielding each URI. A continuation reads only that shard's `entities`, updates the existing
  spill, and returns `{"missing": null | [original_consumed_ordinal, relation_id]}`. No subsequent
  candidate is admitted once the remaining obligations are empty.

* `verify-shards {"inspect": {"uri": ..., "expected": [schema, name, fingerprint, shard_id,
  target_snapshot], "mode": "identity" | "full" | "selected", "swift_candidates": bool}}`
  authenticates the expected metadata fields and projects row facts from an immutable shard.
  Selected reads first use identity-only mode, then Python checks source custody before the
  selected scan. Full mode does not validate declared row counts. Selected mode counts distinct
  binary-collated entity identities and all relations, comparing ordinary integer-map declarations
  natively. Noncanonical declarations retain their SQLite types for Python's original JSON/sum rules.
  When Swift filtering is requested, native SQL streams only candidate locations and payloads to
  private `projection.sqlite`, one row at a time; rows never enter the control envelope. Python
  applies the same path, JSON, coverage-gap and nested Swift policy to these rows as in an unbuilt
  checkout. Enabled Swift and `job_target_catalog` bypass the Swift scan, not metadata or custody.
  Non-string, non-null legacy full-manifest snapshots keep their reference comparison semantics.

Python still authorizes reads, validates Swift policy and checks source backing. Full named
shard hashing only primes actual per-inode digests; it never substitutes for the expected pin,
producing receipt, or `consume_named`. Selected ancestry envelopes and replay do not invoke either
command on unopened payloads. An unbuilt checkout uses SQLite joins in private scratch; an installed
kernel failure is never retried in Python. `TMPDIR` may select private-workspace storage outside a
read-only run archive; otherwise a temporary sibling of the run is used.

To benchmark end-to-end Python manifest verification against `verify-shards`, use the
prototype branch `feat/rust-heavy-io-kernels` (`1f0cf4042d1d546acbc8d28578a2718f54ae219a`);
`main` keeps `appsec_review.retrieval.index.load_verified_manifest` pure Python.
