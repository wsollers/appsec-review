---
title: "Build-bound debug-symbol indexing"
kind: "architecture"
subsystem: "code intelligence"
status: "current"
jobs: ["job_debug_symbol_indexing"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Build-bound debug-symbol indexing

## Decisions and scope

1. A run selects `compiler_target=clang|msvc`. The CLI spelling is
   `--compiler-target`; the Dagster launch tag is `appsec/compiler_target`.
   This is distinct from the existing target checkout path. The default is
   `clang`, preserving the existing native analysis lane. The resolved selection
   is immutable, hash-bound to the configuration, and part of submission and
   resume identity. Capacity overlays cannot change it.
2. The selector chooses the debug-symbol interpretation lane, not the machine's
   operating system. Clang-produced DWARF and MSVC-produced native PDB are the
   initial formats. Building arbitrary Visual Studio projects is not introduced
   by this feature; existing Windows build execution approval gates still apply.
3. `job_debug_symbol_indexing` consumes accepted, content-verified artifact
   evidence. It never searches a mutable target checkout for symbols. Its
   persisted `decide.target` unit selects `clang_dwarf` or `msvc_pdb`; the
   unselected extraction unit records an explicit skip without invoking its
   reader. Publication joins the selected lane and preserves upstream shards.
   The job is enabled in the default configuration and normal review graph:
   usable debug-symbol artifacts are processed automatically, without a separate
   opt-in or manual job launch. Metrics and telemetry are part of the default
   producer/retrieval path, not optional instrumentation.
4. Binary/debug pairing must precede symbol publication. Use embedded DWARF,
   verified ELF build-ID/debug-link association, or PE CodeView/PDB GUID and age.
   Matching basenames, paths, or symbol names are not identity evidence.
   Unsupported pairing formats are named gaps rather than guessed matches.
5. Normalize compilation units, functions/signatures, address ranges, inline
   frames, source locations, and type layouts into a dedicated `debug_symbols`
   shard. The shared vocabulary is in `appsec_review.debug_symbols.contract`.
   Intervals are unsigned 64-bit half-open ranges; addresses are build-relative,
   not unqualified ASLR-dependent runtime addresses.
6. Source names from debug data are untrusted metadata. Source excerpts require
   a separately verified accepted source identity and checksum relationship.
   Unverified names never create an exact source binding. Public/partial symbols,
   optimization, unsupported location expressions, split debug data, and parser
   limits remain explicit per-family coverage gaps.
7. One typed tool, `query_debug_symbols`, serves symbol, address, source-range,
   type-layout, inline-frame, compilation-unit, coverage, and graph-link modes.
   It takes accepted identities, closed facets, bounded addresses and pagination,
   never SQL, shell, regular expressions, filesystem paths, or download URLs.
   Existing retrieval integrity, capability, response-byte and scope checks apply
   equally to MCP and in-process review cells.
8. Graph links are evidence-backed joins, not inferred call edges. Debug symbols
   do not establish taint flow, complete call graphs, runtime values, vulnerable
   dependency versions, exploitability, or absence of executable code.
9. Extraction is offline and resource-bounded. No target execution, debugger
   expression evaluation, embedded source-server execution, automatic symbol
   download, or external upload is permitted. Raw private symbols/tool output
   remain protected evidence; only normalized approved fields enter retrieval.
   The production exporter reuses the exact immutable compiler image from the
   accepted build receipt, in a fresh restricted container, with only the
   accepted input and package-owned launcher mounted read-only. Managed compiler
   images provision both LLVM readers. A pinned managed LLVM compatibility image
   handles prebuilt artifacts, [Windows MSVC products](../operations/windows-msvc-build.md),
   unavailable/incompatible build environments, and
   older images missing readers. This is measured environment selection, not a
   change of format lane or a retry after parser failure. Host executable paths
   are not production configuration.
10. Producer and query telemetry uses existing structured events and operational
    metric aggregation. Events carry target, lane, counts, duration, coverage,
    gaps, limits, and tool identity; never raw source, symbol names, or private
    paths as metric labels. Failure and unavailable coverage are not zero-result
    success.

## Workflow and failure semantics

```text
start / review-start
    compiler_target + profile + overlay
                 |
    frozen resolved configuration
                 |
accepted artifact catalog + accepted source identities
                 |
          decide.target
           /          \
 extract.clang_dwarf   extract.msvc_pdb
       selected          skipped          (or the reverse)
           \          /
       acceptance.publish_handoff
                 |
   immutable debug_symbols SQLite shard
                 |
   accepted composite manifest + dataset inventory
                 |
      shared retrieval core
         /              \
 review-cell loop     read-only MCP
```

Both extraction units are visible in the orchestration graph. A nonselected
unit does no artifact parsing and invokes no tool. Its explicit skip is not
an unavailable-coverage gap for the selected target. A selected lane with no
usable debug information publishes unavailable or partial coverage, including
the reason; it never substitutes the other compiler lane.

Malformed input, missing tools, unsupported debug variants, and exhausted parser
bounds are coverage failures. Hash substitution, an escaped run-owned reference,
or a conflicting frozen selection is an integrity failure and prevents
publication. The target program is never launched to recover missing facts.

Resume reuses accepted work only when configuration, accepted upstream handoffs,
artifact hashes, parser/tool identity and parser bounds still match. A changed
compiler target needs a new application run. Rebuilding with debug flags creates
a different artifact and is not a substitute for matching the reviewed artifact.
The execution-plan `/2` and decision `/2` contracts bind the declared reader
release, managed image pin, parsed runtime policy and reader limits. The image
pin and release are read from the run's manifest-verified resolved
configuration; the retained host-pins bytes must match its frozen host record.
The recipe catalog supplies approval and runtime policy, not host-observed
image IDs. Run-aware identity probing uses the same execution plan as decision
and export validation, including for a job not yet attempted during repair.
Neither current host pins nor Docker tag resolution can replace frozen inputs.
The reader identity contract is `appsec-review/offline-debug-symbol-readers/7`, including bounded
interval lookup, repaired native record associations, direct PDB reading without LLVM, streamed DWARF
dumps and source paths resolved through the accepted compile database's prefix maps. Supplied reader sources, launcher and manifest are
not hashed as customer evidence. Operators bump `job_debug_symbol_indexing`
(or its `platform` fallback) when changing those supplied components; an
undeclared release explicitly disables reuse. Private launcher staging checks
exact byte equality with the installed package before and after execution,
without publishing platform payloads as evidence or content objects. Artifact
decisions bind build-image provenance through the accepted language-build handoff.
Exports use file-backed streams with a kernel file-size bound, a subprocess
deadline and container resource limits; host stdout capture never buffers the
exported metadata stream. The DWARF reader parses the retained dump one compile unit
at a time and checks its hash while it reads, so `reader.max_dump_bytes` can be far
larger than `reader.max_output_bytes`, which bounds the parsed records. The PDB
export is bounded the same way: one that holds more than 100,000 records is checked as a whole
on disk and then indexed in batches of whole modules, so no part of the job holds a whole program.
The job reads a few artifacts ahead, largest programs first, and frees each one's
parsed records once no later copy of the same bytes can reuse them. Each normalized fact retains its execution-receipt
references, and accepted loading revalidates the protected export/receipt hashes.

## Normalized records and indexes

The shared contract defines `SymbolRecord`, `SourceSpan`, `AddressRange`,
`Extraction`, and the closed record/query enums. Each indexed record additionally
retains the accepted artifact identity and SHA-256, debug-artifact SHA-256,
selected lane, producer identity, native record key, and resolving evidence.
Parent keys preserve lexical/inline ownership; they are not call edges.

| Record family | Required meaning | Missing information |
| --- | --- | --- |
| Symbol | Function/data/type identity and recorded name; recorded signature when available. | A missing signature or parameter type is unknown, not an inferred prototype. |
| Source range | Half-open binary range and recorded line/column; exact source identity only after checksum binding. | Path-only source names cannot authorize excerpts or establish a source revision. |
| Type layout | Recorded byte size, member offsets, array bounds and referenced types where emitted. | Dynamic layout expressions, opaque types and absent private type streams are explicit gaps. |
| Inline frame | Recorded inline origin and parent/address relationship. | Optimization may omit or merge information; do not manufacture a unique frame. |
| Compilation unit | Recorded compiler/unit metadata associated with this artifact. | Metadata is not complete build provenance; accepted build receipts remain authoritative. |
| Graph link | An independently supported link to an existing accepted entity. | Names alone nominate a match; they do not establish an exact cross-build graph link. |

Use the common entity/location/relation and coverage tables, plus indexed
artifact/family/subject facets and address intervals. Unsigned address ordering
must preserve the full range including the exclusive `2**64` endpoint; fixed-width
hex storage is suitable where SQLite signed integers are insufficient.
Index construction, not a model turn, does parsing and expensive normalization.

Matching source records requires a checksum algorithm actually supplied by the
debug format and verification against accepted source bytes. An absolute debug
path is never opened. Unbound private source names are omitted or hash-labelled
in public index payloads; raw names remain in protected evidence.
Candidate lookup uses bounded accepted path/checksum indices rather than an
inventory scan for every record. Verified source bytes and byte-line offsets
are cached within explicit memory bounds; an oversized offset table produces
`source_line_offset_bound`, not a guessed source span.

## Query and authority contract

`query_debug_symbols` uses the common retrieval response envelope, deterministic
pagination, accepted-shard verification, coverage rows and resolving identities.
The eight modes are `symbol`, `address`, `source_ranges`, `type_layout`,
`inline_frames`, `compilation_units`, `coverage`, and `graph_links`.
An address is meaningful only with an exact artifact identity. Source-range
lookups use accepted source identities, not arbitrary source path arguments.
Row limits are at most 100; common byte, page, depth and timeout policies still
apply. A cursor is bound to the query and accepted manifest.

Review-cell and MCP capability checks must constrain the requested and returned
subjects. Adding a tool name to an allowlist is insufficient without query and
response scope enforcement. An unsupported mode/input combination is rejected,
not interpreted as an unconstrained enumeration.

Facts read from debug bytes are observed metadata. Their source/graph
associations are computed mappings whose exactness must be recorded separately.
Names and signatures never by themselves establish a security property.

No new runtime skill is needed merely to describe this retrieval tool:
review cells receive the capability-filtered tool schema in their turn catalog.
Runtime skills are for separately configured model jobs, not symbol parsers or
review-cell tools. Existing role permissions and the shared catalog must be
updated rather than copying repository-agent guidance into worker prompts.

## Telemetry contract

Use `DEBUG_SYMBOL_TARGET_SELECTED`, per-artifact completion/failure events,
`DEBUG_SYMBOL_INDEX_COMPLETED`, and `DEBUG_SYMBOL_QUERY_COMPLETED`, alongside
existing job/unit/tool lifecycle events. Index completion reports
`compiler_target`, `artifact_count`, `record_count`, `gap_count`, and
`duration_ms`. Query completion reports its closed `mode`, `returned_count`,
`gap_count`, `truncated_count`, and `duration_ms`.
`DEBUG_SYMBOL_READER_COMPLETED` reports closed reader/environment/outcome labels,
duration and output bytes; `DEBUG_SYMBOL_READER_FALLBACK` records the bounded
compatibility reason. Image identities are retained as provenance, not private
symbol/path labels.

The run-metric `debug_symbols` section exposes the latest index snapshot rather
than double-counting records across attempts. It counts attempts, failures, and
observed query work separately. Unknown/missing numeric measurements stay null
with metric gaps. These are operational quality/coverage metrics, not counts of
confirmed vulnerabilities.
The `readers` section separately counts environment attempts, fallbacks and
outcomes, and sums observed export bytes and durations.

## Test-first acceptance matrix

Both compiler targets must exercise the same normalized contract. Tests precede
implementation within each chunk and use injected bounded readers, plus genuine
tool-produced fixtures where the required tools are available.

| Boundary | Required assertions |
| --- | --- |
| Run admission | Closed enum; CLI and launch tags; default; profile/overlay composition; immutable selection; changed-target resume refusal; submission identity separation. |
| Decision node | Persisted route; exactly one reader invoked; unselected lane skipped; both lanes rejoin publication. |
| Pairing | Correct embedded/separate match; binary and symbol hash drift; wrong PDB GUID/age; wrong build ID; ambiguous companion; unsupported input; no name-only trust. |
| Reader environment | Exact accepted image rather than mutable tag or host PATH; provisioned readers; pinned prebuilt/legacy compatibility image; read-only input/launcher; no network; kernel output bound; receipt hash verification and resume invalidation. |
| Normalization | Functions/signatures, layouts/member offsets, ranges, inline ancestry and compilation units from DWARF and PDB; deterministic identities; unsupported records named. |
| Source authority | Path-only mapping stays non-exact; checksums verified against accepted bytes; external paths never opened; missing source remains binary-resolving evidence. |
| Index publication | Shard integrity, deterministic fingerprint, preserved upstream shards, declared datasets, protected raw artifacts, coverage inventory, resume invalidation. |
| Retrieval | Every mode; exact subjects; half-open range boundaries; 64-bit addresses; stable pages; cursor query binding; cross-artifact/package denial; byte/time/row bounds; unavailable versus empty. |
| Safety | No network/execution; malformed/truncated reader output; tool exit/timeout; oversized files/records; dangerous source-server metadata retained only as data. |
| Observability | Decision/scope/query events, numeric counts and durations, gap and truncation counts, metric aggregation, no private text labels. |
| Regression | Existing run-selection, graph topology, artifact indexes, MCP, review capabilities, dataset inventory and skill-separation suites. |

## Implementation ownership

The manager owns launch/configuration/orchestration integration and this design.
Independent chunks own symbol readers, the indexing job, and retrieval/capability
integration, each with its own focused tests. Shared contract changes are
reconciled by the manager. No image pin is changed without a live build on its
owning host, and no feature branch is pushed without user authorization.

See [operations](../operations/debug-symbol-indexing.md) for managed reader
environments, supported formats and normal launch commands. Implementation
status and host-dependent validation limitations are recorded in the
[implementation report](../reviews/debug-symbol-indexing-implementation.md).


## Tuning and whole-job recovery: `job_debug_symbol_indexing`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.max_artifacts` | `50000` | coverage | 1..1000000 |
| `settings.reader.max_depth` | `128` | coverage | 1..256; cross-field checks apply |
| `settings.reader.max_input_bytes` | `4294967296` | coverage | 1..4294967296; cross-field checks apply |
| `settings.reader.max_dump_bytes` | `2147483648` | coverage | 1..4294967296; cross-field checks apply |
| `settings.reader.max_output_bytes` | `268435456` | coverage | 1..268435456; cross-field checks apply |
| `settings.reader.max_records` | `1000000` | coverage | 1..1000000; cross-field checks apply |
| `settings.reader.max_records_total` | `4000000` | coverage | 1..10000000; cross-field checks apply |
| `settings.reader.timeout_seconds` | `900` | execution | >0..1800 seconds (fractional permitted) |

† The [executing job/parser](../../src/appsec_review/config/debug_symbols.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `steps.decide.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.extract.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
