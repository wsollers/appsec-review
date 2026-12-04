# clangd-normalize

> **Status on `main`:** Standalone experimental crate retained for source inspection and manual
> CLI benchmarking only. Not wired into `src/appsec_review/` or `deploy/dagster/Dockerfile`.
> References to Python adapters below describe the prototype boundary preserved on
> `feat/rust-heavy-io-kernels` (`1f0cf4042d1d546acbc8d28578a2718f54ae219a`).


`appsec-kernel clangd-normalize --protocol=1` accepts `{"manifest":"<absolute private JSON path>"}`.
The manifest carries Python-admitted YAML stream paths and digests, the exact source grants and
dispositions, scope limits, shard, project and snapshot. File URIs are lookup keys, never files
to discover or open. The kernel executes no tools. Only an unbuilt checkout uses the Python
reference normalizer; failure of a selected kernel is not an invitation to retry there.

The reader consumes terminated clangd YAML documents one at a time, retaining scalar strings
and decoding YAML 1.2 quoted escapes. A malformed batch is rolled back; an incomplete final
document is never accepted. Both produce explicit faults for the Python job's safety policy.
A document budget does not waive verification of the full raw stream's original digest.
Private SQLite tables stage batch records, merged USR IDs, candidates in admission order, and
previously seen reference signatures. A bounded cache maps UTF-16 columns against the exact
hash-verified source bytes; positions inside surrogate pairs, line terminators, or out of range
do not acquire byte spans.

`!Symbol` and `!Refs` produce the existing symbol, CALLS and REFERENCES rows. `!Relations`
documents count once each in both `unaccounted_documents` and `excluded_relation_documents` and
retain the reference gap `clangd index contains unsupported document tags`. No predicate or endpoint
is turned into a call or reference occurrence. Original tool receipts retain the raw documents.
Other unsupported tags and limits remain visible in coverage.

The result names fixed private `records.jsonl` and `summary.json` files. Python streams records
through the shared identity, redaction and location-ID contracts into
`IndexBuilder.build(normalized_records=...)`. Coverage, immutable publication, and custody remain
Python-owned; neither output file is an accepted shard or a publication grant.

The job's `_index_scope` uses the private writer stream for both single- and multi-batch native
normalization. A checkpoint hit skips normalization; an existing fingerprinted shard is attested
rather than rewritten. With no binary the reference parser appends typed records to `IndexBuilder`.
A direct `normalize_scope` call without `normalized_records` also fills the builder's in-memory
lists, even when it uses the native parser. Supplying `normalized_records` requires the kernel.
Strict document faults stop before either the typed lists or the writer stream receive rows.
