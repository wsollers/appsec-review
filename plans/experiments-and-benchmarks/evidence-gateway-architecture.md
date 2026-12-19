---
title: "Retrieval surfaces: tools, MCP, review cells, and skills"
kind: "architecture"
subsystem: "code intelligence"
status: "current"
jobs: ["job_binary_evidence_indexing", "job_independent_review_club"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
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
     |-- review cells: the application runs each model "retrieve" request in-process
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

### Defensive discovery, handoff and measurement

For an ordinary non-blind lead review, the package is a starting point. The refuter,
verifier and adjudicator can ask `find` for an exact name or entity kind in an admitted
index, resolve the returned identity with `find`, then use `read_excerpt` for a location
or `resolve_evidence` for a tool observation. For example, an `ast_node` from `analysis`
can have a verified target location even when there is no separate `source` shard.
Graph facts, Clang AST/LLVM IR, debug symbols, binary pseudocode and scanner results use
the same identity contract. Their distinct evidence strengths do not change. An identity
without a resolving location does not become an excerpt.

The three implementation slices meet at existing application-owned interfaces:

```mermaid
sequenceDiagram
    participant D as Ordinary defender
    participant C as Application / scoped adapter
    participant R as Accepted RetrievalCore
    participant A as Receipt consumer
    D->>C: 1. Find an exact name or kind in the selected run
    C->>R: Authorized typed read
    R-->>C: Entity, source location, coverage and continuation
    C-->>D: Bounded page, then identity-addressed follow-up
    C-->>A: 2. Terminal receipt: identities actually delivered
    Note over A,D: A recipient must establish its own read; a handoff is not corroboration
    Note over A: 3. Operator-only SAST exposure reporting, never a worker input
```

Producer status and inventory counts describe availability, not evidence. An inventory
deadline preserves counts already read and marks the rest unknown. A known zero stays
zero. The discovery page distinguishes a clean `no_match`, unavailable or partial coverage,
timeout and truncation (including a continuation cursor or clipped excerpt). A query
that returns a page cannot certify absence outside that page. Discovery is capped at
64 KiB per result or a smaller issued byte limit. Protected credential paths and
private-key files are withheld from defensive excerpt reads; recognized credential
literals are redacted before byte clipping. Redacted text is not the original bytes.

The stdio CLI still serves the **operator**. A trusted host can separately construct a
`ScopedRetrievalMcpAdapter` with an ordinary defensive task and a selected `RetrievalCore`;
its JSON-RPC `tools/list` advertises only `find`, `resolve_evidence` and `read_excerpt`.
The signed grant pins the run, target/package, role, task, round, manifest and read view.
Only package or previously delivered entity IDs work for follow-ups. A package-only
MCP token cannot opt into discovery. Cells use the in-process protocol, not this token
or the operator's run/log interfaces. No additional discovery grant goes to proposers,
hunters, chain challenges or PoC workers. An ordinary proposer's receipt may record
rows from its already-authorized reads; this neither changes its tools nor supplies
proof to another cell.

### SAST-blind dissection surface (`job_independent_review_club`)

`job_independent_review_club` opens `RetrievalCore` through a pinned, non-SAST `IndexSelection`
(`read_view_sha256`) and issues `CellCapability` records with `scanner_blind = true`
([`independent-review-club.md`](independent-review-club.md)). Both the board and retrieval
use a positive structural producer/index policy. Source, Tree-sitter, unseeded compiler
and symbol output, build, binary and history can contribute independently. Structural
CodeQL is not SARIF: a graph shard is eligible only with an explicit unseeded,
uncorrelated producer attestation. Legacy or mixed graphs are a gap. Scanner findings,
priority, correlations, raw tag shards and unaudited precomputed projections are not
retrieval inputs. Only the board can project tags; every citation must name an admitted
shard and every parent must have independent lineage. A mixed or missing parent cannot
contribute to tags, PII metadata or ranking. Unavailable families do not remove an
otherwise eligible source component.

Within `scanner_blind = true` cells, `query_observations`, `query_codeql`, the `observations`
index, and any `asr:tool_observation:` entity or prefix are denied, and
`cell_retrieval.filter_graph_rows` strips `tool_observation` rows and references from `graph`
results. `query_artifacts` remains permitted strictly over the non-SAST `artifacts` catalog
shards in `IndexSelection` (produced binaries and archives from `job_artifact_indexing`);
`observations` and scanner `evidence` shards are absent from the view and scanner/tool alert
filters cannot surface SAST findings.

## Reading older documents

In design documents written before this page, "MCP endpoint", "MCP tool" and "models query through
MCP" usually mean **a typed retrieval tool that a worker can ask for**. Read them as "retrieval tool".
Where a document says a model "infers away from the precomputed neighborhood through MCP", the model
asks for those rows with the retrieval tools; for a review cell the request runs in-process, not over
the MCP transport.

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
and `query_call_paths` query `analysis/alternate-cpg`, not the CodeQL `graph` shard. Their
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
