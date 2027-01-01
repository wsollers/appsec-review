---
title: "Retrieval surfaces: tools, MCP, review cells, and skills"
kind: "architecture"
subsystem: "code intelligence"
status: "current"
jobs: ["job_binary_evidence_indexing", "job_independent_review_club"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Retrieval surfaces: tools, MCP, review cells, and skills

Four things in this repository are easy to confuse because older documents use "MCP" for all of
them. They are different, and this page is the one place that says which is which.

| Term | What it is | Who uses it |
|---|---|---|
| **Retrieval tool** | A typed, bounded read of accepted index shards, for example `search`, `find`, `read_excerpt`, `trace`, `resolve_evidence`, `query_observations`, `query_build_security`, `query_code_graph`. The names and parameter schemas are in `docs/schemas/retrieval-mcp-tools.json` and `src/appsec_review/mcp/schema.py`. | Every consumer below. |
| **Retrieval core** | `appsec_review.retrieval`: the code that opens the accepted shards read-only and answers a tool call. | Jobs, review cells, and the MCP adapter. |
| **MCP adapter** | `appsec_review.mcp` and the `appsec-review-mcp` command: one read-only JSON-RPC stdio operator service selecting an explicit application run. Accepted retrieval is manifest-pinned; operational inspection can report missing/unaccepted state. | External development clients and the OWASP workbench. **Not** review cells. |
| **Runtime skill** | A bounded guidance file under `pipeline/skills/<name>/SKILL.md`, registered for allowed jobs and hash-pinned with their guidance. | Configured model workers, including the review roles' selected evidence-checking procedures, `independent-club-workflow` (`job_independent_review_club`), and `binary-evidence` (attached only when the run has a binary shard). It grants no tools. |

## How each consumer reaches the data

```text
accepted index shards (read-only, hash-verified)
        |
  retrieval core  (appsec_review.retrieval)
     |-- jobs call it directly (indexing, prioritization, package assembly, scoring, ...)
     |-- review cells: the application runs each model "retrieve" request itself, in a lookup worker process
     '-- MCP adapter: stdio server for external clients
```

- **Review cells (red, blue, verifier, hunter) never use MCP and have no tools.** The Claude CLI
  transport passes `--tools "" --allowedTools ""`. The model answers each turn with either
  `{"action": "retrieve", "requests": [{"tool": …, "parameters": {…}}]}` or `{"action": "final", …}`.
  The application authorizes each request against the cell's capability (`review/capability.py`),
  runs it on the retrieval core, and returns the bounded rows in the next turn. Query, token, turn and
  byte budgets are enforced by the application. The model never opens a socket, a file or a process.
- **The tool catalog is part of the prompt.** Each cell is told which tools it is granted, their exact
  parameter schemas, and a worked request (`turn_protocol.tool_catalog`). It is not discovered through
  an MCP `tools/list` call.
- **Scoped review authority is shared, transport is not.** The review cell loop and the scoped MCP adapter apply the same
  rules: only granted tools, no `path`, glob, regular expression, query-language or URL parameters,
  entity-scope checks, and page, depth and byte caps. A review cell's capability is a frozen record
  bound by hash to the run, manifest, package, role and round. The scoped MCP session uses the role
  tool lists in `mcp/capability.py::_ROLE_TOOLS`.
- **Operator queries are not review capabilities.** The external stdio service additionally reads
  bounded run/job/attempt metadata, structural log pages and exact recorded recovery plans. Its
  optional fixed Dagster query requires a trusted startup endpoint and checks the dispatch UUID's
  application tag. `lookup_control_crosswalk` reads the pinned ASVS reference release independently
  of the selected run; it supplies reference context, not a finding or mitigation verdict.
  By contrast, `query_dfd_controls` calls Python `RetrievalCore.query_dfd_controls` on the
  selected run's accepted `observations/threat-model-stride` shard. It pages threat assessments
  and, separately, flow-only boundary context by exact DFD ID. The producer puts these in an
  operator-only table, not the shard's searchable entities or relations. Generic `search`,
  `find`, and `query_observations` do not return the control records. Neither tool is grantable
  to a review cell.
  The service never mutates a run, executes a plan, or exposes raw streams. These schemas
  live in `mcp/operator_schema.py`, not worker tool catalogs. See
  [`retrieval-mcp.md`](../operations/retrieval-mcp.md) for explicit client registration and limits.
- **`query_owasp_workbench` is MCP-only.** It reads a separate store, so it is not grantable to a
  review cell. This does not exclude OWASP context from review: accepted publications project to
  PRECOMPUTED `control_evidence`, then provisional lead/hunt packages and labelled red/blue/verifier
  requests with authority links and original evidence refs. Those interpretations are indirect for
  every final predicate. Review cells retrieve underlying evidence through their granted in-process
  tools, not by opening the workbench through MCP.
- **Runtime skills carry no target facts or tool grants.** Selected review procedures explain
  evidence checks and syntax-only limitations without naming new tools or setting policy. The role,
  persona and governing-rules guidance a review cell receives is assembled from `pipeline/guidance`
  and `pipeline/prompt-fragments`, and is hash-pinned in the run. See
  [`review-protocol-v2.md`](review-protocol-v2.md).

### Reading the behavior cloud

The operator can page **assignment rows**, for example with `search` and
`{"indexes":["tags"],"kinds":["tag_assignment"],"query":"func:memory:release","limit":10}`.
`find` on a returned identity supplies the bounded tag payload (subject, basis, rule and
evidence references) and its primary top-level `location`. Generic retrieval suppresses nested
`path` keys and protected fields: follow a citation's identity for its own location rather than
expecting the original producer JSON. The `tag-cloud.json` rollup is an attempt artifact, not
a file the operator can open over MCP. Neither a search miss nor an integrity error is a zero
count. In particular, a mismatched pinned feed blocks accepted retrieval; the tag feature does
not bypass verification.

After review-data indexing, an operator can use `find` with `indexes:["precomputed"]` and
`name:"behavior func:memory:release"` for the count summary, or `name:"func:memory:release"`
for primary observations. A `search` for the subsystem's name returns its `modeled_subsystem`
row. Page `query_precomputed` with `query_set:"threat_boundaries"` and that row's `identity`
as `subject` for its modeled modules and inherited behaviors. Follow an inherited row's
`observation_identity` with `find` for the direct site. Use that identity as the precomputed
query subject to retrieve supporting citations and any modeled flow references. The dedicated
`query_threat_boundaries` tool still returns only boundary records, not all rows in that set.

A record shows at most 16 of a boundary's files and says how many it leaves out. A review cell may
follow a boundary row if the row shows a file of its package or if the package itself carries the
boundary. Since `assemble-review-packages/19` the packages of the paid lanes carry the boundaries
of their files (context role `trust_boundary`), so a query by `boundary_id` or `trust_level` works for
them even when the shown 16 files are others.

For an identifiable-data search, use e.g.
`{"indexes":["precomputed"],"name":"behavior data:potential-upload:photo","limit":5}` with `find`.
Check `privacy_state_counts`, not just node size; search separately for `data:upload-flow:photo`
or `data:personal-flow:email` to locate supported paths. A result carries its category, basis,
rule and citation coordinates, not document examples, metadata values, upload content or value
hashes. For these privacy categories, direct `tags` assignment lookups expose only structural
metadata, even when an indexed citation carries extra fields. `read_excerpt` on a privacy
assignment/projection returns a metadata-only gap instead of adjacent source text. Normal,
independently authorized source evidence access is unchanged;
these labels do not certify that a target repository itself contains no personal information.

A review cell may request an indexed row **in-process** only through tools, indexes and
subjects permitted by its frozen capability or admitted read view, within page and byte
limits. In the shipped role registry only `hypothesis_hunter` lists generic `query_precomputed`;
this does not grant every hunter every row. The external *scoped* MCP adapter is different
again: its `find` requires a granted identity and its precomputed query requires a granted
query set and subject.
A model receiving a tag label in a package has not necessarily received its source
evidence. The full operator catalog and the raw rollup artifact are not available to the model.

### SAST-blind dissection surface (`job_independent_review_club`)

`job_independent_review_club` opens `RetrievalCore` through a pinned, non-SAST `IndexSelection`
(`read_view_sha256`) and issues `CellCapability` records with `scanner_blind = true`
([`independent-review-club.md`](independent-review-club.md)). The selection admits structural,
compiler, symbol, and binary shards?source, Tree-sitter `analysis`, Joern CPG, SVF alias slices,
CodeQL `graph` facts, clangd symbols, `debug_symbols`, Clang AST/LLVM IR, `build_security`,
produced-artifact `artifacts` (`job_artifact_indexing`), Ghidra `binary`, DFD, history, and
non-SAST behavior/PII metadata `tags` (`PiiMetadataRef` carries metadata only)?while excluding
`job_evidence_collection`, `job_codeql_analysis` SARIF `observations`,
`job_clang_static_analysis`, `job_cbmc_analysis`, `job_esbmc_analysis`, and
`job_artifact_security_analysis`.

Within `scanner_blind = true` cells, `query_observations`, `query_codeql`, the `observations`
index, and any `asr:tool_observation:` entity or prefix are denied, and
`cell_retrieval.filter_graph_rows` strips `tool_observation` rows and references from `graph`
results. `query_artifacts` remains permitted strictly over the non-SAST `artifacts` catalog
shards in `IndexSelection` (produced binaries and archives from `job_artifact_indexing`);
`observations` and scanner `evidence` shards are absent from the view and scanner/tool alert
filters cannot surface SAST findings.

### Lookup worker processes

The inference security review, the review club and remediation planning run many lookups at once.
Their cores come from `open_worker_core`
([`retrieval/workers.py`](../../src/appsec_review/retrieval/workers.py)): the same public lookup
methods with the same answers, but each lookup runs in a process of its own. Python runs one thread
of a process at a time and `sqlite3` hands the interpreter over at every row, so lookups in threads
wait for each other.

- **Helper.** `python -m appsec_review.retrieval.worker_process` opens the core once (selection,
  manifest, validation snapshot, shard digests, shard routes, call sites with an unknown target), closes
  every index connection, freezes its objects and then splits off workers for as long as the core is
  open. It never runs a lookup and has one thread and no SQLite connection when it splits. Workers
  share its memory and open their own connections. They still compare every index file with its pinned
  identity at each use.
- **Sharing.** Cores opened in one process with the same opener and options, pinned to a manifest hash,
  share one helper until the last of them is closed. A different selection, limit or
  `read_view_sha256` never shares: the SAST-blind club cannot reach a worker of the full view.
- **How many.** There is no fixed worker count. When a lookup has to wait, `workers_allowed(live,
  waiting)` says how many workers may exist. It is given to `open_worker_core`, or once for the whole
  process to `set_lookup_defaults`. Without that callable the processors and the free memory decide,
  using the measured private memory of the workers and keeping 4 GiB free. One worker is always
  allowed. Workers above the allowed number end after their lookup; idle ones end after 30 seconds.
- **Time.** A lookup's limit starts when a worker picks it up. It is the core's `timeout_ms`, or the
  caller's own limit (debug symbol layouts); the caller waits for that limit plus a minute. Waiting for a
  worker is recorded separately (`worker_wait_ms`) and ends early when `stopping()` says so or the core is
  closed.
  Opening the shared helper has 24 hours: a shard of tens of GB may be read once in full. A helper that
  is not ready by then is ended and the job reports it.
- **Failures.** A worker that dies is replaced and its lookup runs once more. If that one dies as well, or
  no new helper can be opened, the lookup is lost and `LookupLost` is raised: that is a fault of the machine,
  so the step runs once more and then stops. Its `RETRIEVAL_QUERY` record is still written, with
  `lookup_unanswered: lost`. A worker that overruns its limit by more than a minute is ended and its lookup
  counts as unanswered: the answer has status `timeout` and the gap `lookup unanswered: ...`, never an empty
  `ok`. A helper that dies or stops answering is replaced; the new one must report the same read view. When a review cell's
  `query_code_graph` subject has to be looked up first and that lookup has no complete answer, the request
  ends as `tool_error` with a coverage gap, not as a denial.

Code that needs a read with no public method calls `core.run_read("module:function", ...)`; the
function gets the core first and runs in a worker. `_execute`, `_routed_read` and `_database` raise on
the calling side. Every other user (the operator MCP server, indexing, OWASP assessment, package
assembly, claim scoring) opens a `RetrievalCore` and looks up one after another in its own process.

A handler that turns unreadable content into a named answer (`read_source_lines`, `read_excerpt`, a missing
index, a package section) first calls `machine_faults.raise_machine_fault(error)`. Too many open files, an
I/O error, no memory, no thread, a full disk or a lost lookup is raised, also when another error wraps it.
A missing, refused, too large or garbled file keeps its named answer.

Lookups take no shared lock. `RetrievalCore` keeps locks only for its connection-pool list and for
loading a shard snapshot or route table once; a worker never has to wait for them.

## Reading older documents

In design documents written before this page, "MCP endpoint", "MCP tool" and "models query through
MCP" usually mean **a typed retrieval tool that a worker can ask for**. Read them as "retrieval tool".
Where a document says a model "infers away from the precomputed neighborhood through MCP", the model
asks for those rows with the retrieval tools; for a review cell the application runs the request, not the
MCP transport.

## What is precomputed, and what a model has to ask for

Producers publish shards ahead of the review: the multilingual CodeQL code graph (call sites with `CALLS`
edges, `sink_site`, `range_fact`, `guard_fact`, `dataflow_path`, `flow_summary`, `entry_point`) from the
seeded CodeQL neighborhood to the configured call depth, plus observations, build provenance, tags and
history. The code graph is seeded around finding locations, not whole-program. The Joern CPG producer
is disabled by default. When `[binary_decompilation]` configures binaries, `job_binary_evidence_indexing`
publishes bounded `binary` shards (`binary_function`, `binary_call_site`, `binary_import`,
`binary_string`) from the frozen Ghidra publications; they are read with the same `search`, `find`,
`trace` and `read_excerpt` tools ([`binary-decompilation.md`](binary-decompilation.md)). A package carries the identities and, under review protocol v2, the labelled
neighborhood facts for its lead; everything else is a retrieval-tool call.

The default-on debug-symbol producer adds a separate `debug_symbols` shard for
the run-selected Clang/DWARF or MSVC/native-PDB lane. `query_debug_symbols`
provides bounded symbols, address/source ranges, type layouts, inline frames,
compilation units, coverage and existing graph links. Both review-cell and MCP
capabilities constrain these reads. This is a retrieval tool, not a runtime
skill or an interactive debugger; see [the design](debug-symbol-indexing.md) and
[operations](../operations/debug-symbol-indexing.md).

`query_input_routes` answers where outside input enters the C/C++ builds, how it gets to a function, file or line, and
what an entry place leads to. It reads the files of [`job_input_route_index`](../operations/job_input_route_index.md), not a
retrieval index. A row has the identity of its source file and is cited like other source evidence. A function without a
known route is never a row: a coverage gap names it and says that this does not show that input can't get there.
Review cells and MCP have it, and the runtime skill `outside-input-routes` explains it to reviewers.

Export packs and language catalogs now exist for C/C++, Java/Kotlin, JavaScript/TypeScript,
Python, Ruby, Go, C#, Rust and deferred Swift. Actual availability depends on accepted databases,
configured pins and per-family coverage; only C/C++ has native cross-check producers. Swift
remains disabled. `list_codeql_databases` and `query_codeql_neighborhood` use the package's exact
graph-scope grants in both MCP and the in-process loop.

Independently, `query_syntax` reads precomputed Tree-sitter definitions, written calls, imports
and identifier occurrences from the `analysis` index. It uses exact source-file grants, not
graph-scope grants, so failed builds/databases do not block source navigation. Its AST results
remain syntax-only and cannot substitute for semantic paths or resolved call targets.

`query_cfg_function` and `query_guard_dominators` separately page the accepted syntax CFG;
partial/unmodeled control flow withholds positive dominance conclusions. `query_cpg_slice`
and `query_call_paths` query `analysis/alternate-cpg`, not the CodeQL `graph` shard. All four use a
lookup index that the consuming job builds first (`data/indexing/cfg-lookup/` and
`data/indexing/graph-lookup/`); without it they answer with a named gap. The graph queries'
provenance tiers, depth limits, omitted frontiers and unresolved dispatch remain qualifications.
The added context queries distinguish routing-only `query_threat_boundaries`, scoped assessed
`query_owasp_gaps`, provisional `query_doc_drift`, `query_engineering_signals`, static
`query_sca_reachability` and build-only `query_sanitizer_readiness`.
Availability in `RetrievalCore` or the public tool catalog does not imply the external scoped
MCP adapter's narrower role catalog grants it, or that a specialized PoC/remediation worker can
call it. See [the hosted query boundaries](querying-and-indexing-skills.md).

## Where to go next

- Tool definitions: `docs/schemas/retrieval-mcp-tools.json`.
- Operating the MCP gateway for an external client: [`../operations/retrieval-mcp.md`](../operations/retrieval-mcp.md).
- Index shards and the retrieval core: [`python-and-retrieval.md`](python-and-retrieval.md).
- What a review cell is shown and may ask: [`review-protocol-v2.md`](review-protocol-v2.md) and
  [`inference-security-review.md`](inference-security-review.md) (R2).
- Runtime skills and prompt composition: `AGENTS.md` ("AI guidance locations").
