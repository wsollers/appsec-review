---
title: "job_cpp_compiled_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_cpp_compiled_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_cpp_compiled_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_cpp_compiled_analysis.md`](../../operations/job_cpp_compiled_analysis.md) | **PDF Edition:** [`job_cpp_compiled_analysis.pdf`](../pdf/job_cpp_compiled_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_cpp_compiled_analysis` (`cpp_compiled_analysis`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `code intelligence` |
| **Execution Mode** | Container + Deterministic |
| **Steps / Tasks** | 9 steps / 9 tasks (max workers: `8`) |
| **Accepted Inputs** | 18 artifacts (14 required, 4 optional) from 4 upstream producer(s) |
| **Published Datasets** | 8 datasets (6 indexed, 2 artifact-only) |
| **Downstream Consumers** | 24 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `analysis`, `build`, `compiled`, `observations` / `coverage`, `find`, `query_dataset_inventory`, `query_precomputed`, `search`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_language_build`, `job_evidence_collection` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Turn accepted native build receipts, including captured native components of other build families,
into compile/link provenance, Clang AST, LLVM IR, Infer diagnostics and binary-symbol indices.
This job replays analysis over accepted materialized build inputs; it is not the original language
build, a proof of complete compilation, or an adjudicator of scanner findings.
A [Windows MSVC build](../../operations/windows-msvc-build.md) can supply PE/PDB artifacts without supplying
a Linux replay environment. This job keeps the affected project blocked with a coverage gap.

---

## 1. Macro Architecture & Trust Boundaries

```mermaid
flowchart LR
  classDef up fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A
  classDef core fill:#0F172A,stroke:#0F766E,stroke-width:2px,color:#FFFFFF
  classDef iface fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef down fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  subgraph UP["Upstream Producers (sealed current/out/)"]
    UP0["job_target_catalog<br/>7 artifacts (7 req / 0 opt)<br/>target_artifact_inputs, source_files +5"]:::up
    UP1["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP2["job_evidence_collection<br/>3 artifacts (2 req / 1 opt)<br/>static_tool_observations, static_tool_evidence +1"]:::up
    UP3["job_target_analysis_plan<br/>3 artifacts (2 req / 1 opt)<br/>planning_feedback_cache, analysis_plan +1"]:::up
  end

  subgraph JOB["job_cpp_compiled_analysis (9 steps · 9 tasks)"]
    ENGINE["job_cpp_compiled_analysis<br/>Mode: Container + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>8 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_cbmc_analysis<br/>2 artifact(s)"]:::down
    DN1["job_clang_static_analysis<br/>8 artifact(s)"]:::down
    DN2["job_code_graph_index<br/>8 artifact(s)"]:::down
    DN3["job_codeql_analysis<br/>8 artifact(s)"]:::down
    DN4["job_cpg_analysis<br/>8 artifact(s)"]:::down
    DN5["job_cpp_symbol_index<br/>8 artifact(s)"]:::down
    DN6["job_dependency_intelligence<br/>8 artifact(s)"]:::down
    DN7["job_document_issue_analysis<br/>6 artifact(s)"]:::down
    DN8["job_dossier_publication<br/>6 artifact(s)"]:::down
    DN9["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN10["job_independent_review_club<br/>7 artifact(s)"]:::down
    DN11["job_inference_security_review<br/>6 artifact(s)"]:::down
    DN_MORE["+12 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
  SEAL --> DN6
  SEAL --> DN7
  SEAL --> DN8
  SEAL --> DN9
  SEAL --> DN10
  SEAL --> DN11
  SEAL --> DN_MORE
```

---

## 2. Intra-Job Execution & Parallelism DAG

Ordered topologically from declared `task.dependencies` (Kahn wave sort). Tasks within the same wave execute concurrently up to configured pool/worker limits.

```mermaid
flowchart LR
  classDef DET fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef CONTAINER fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef LLM fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef FEED fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0F172A
  classDef INDEX fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef SEAL fill:#F0FDF4,stroke:#15803D,stroke-width:1.6px,color:#0F172A

  subgraph S_plan["Step: plan"]
    T0["accepted_cpp_plan<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_prepare["Step: prepare"]
    T1["projects<br/>[DET] W1 · 1w · cpp_build"]:::DET
  end
  subgraph S_catalog["Step: catalog"]
    T2["projects<br/>[DET] W2 · 1w · cpp_build"]:::DET
  end
  subgraph S_binary["Step: binary"]
    T3["projects<br/>[DET] W3 · 1w · cpp_analysis"]:::DET
  end
  subgraph S_compiled["Step: compiled"]
    T4["projects<br/>[CONTAINER] W3 · 1w · cpp_analysis"]:::CONTAINER
  end
  subgraph S_infer["Step: infer"]
    T5["projects<br/>[DET] W3 · 1w · application"]:::DET
  end
  subgraph S_ir["Step: ir"]
    T6["projects<br/>[DET] W3 · 1w · cpp_analysis"]:::DET
  end
  subgraph S_ast["Step: ast"]
    T7["projects<br/>[DET] W4 · 1w · cpp_analysis"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T8["publish_handoff<br/>[SEAL] W5 · 1w · application"]:::SEAL
  end
  T4 --> T8
  T7 --> T8
  T6 --> T8
  T5 --> T8
  T3 --> T8
  T2 --> T7
  T6 --> T7
  T2 --> T3
  T1 --> T2
  T2 --> T4
  T2 --> T5
  T2 --> T6
  T0 --> T1
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: acceptance"]:::step
  PS1["Step: ast"]:::step
  PS2["Step: binary"]:::step
  PS3["Step: compiled"]:::step
  PS4["Step: infer"]:::step
  PS5["Step: ir"]:::step
  PS6["Step: prepare"]:::step
  DS0["binary_symbols<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS0
  MCP0["MCP: find"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: trace"]:::mcp
  DS0 --> MCP1
  DS1["clang_ast<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS1
  DS1 --> MCP0
  MCP2["MCP: search"]:::mcp
  DS1 --> MCP2
  DS2["cpp_blocked_branches<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS2
  MCP3["MCP: coverage"]:::mcp
  DS2 --> MCP3
  DS3["cpp_build_graph<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS3 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  DS4["cpp_case_material<br/>application/octet-stream<br/>(protected)"]:::art
  PS6 --> DS4
  DS4 --> MCP3
  MCP4["MCP: query_dataset_inventory"]:::mcp
  DS4 --> MCP4
  DS5["cpp_plan_and_summary<br/>appsec-review/cpp-compiled-analysis/2<br/>(artifact_only)"]:::art
  PS0 --> DS5
  DS5 --> MCP3
  DS5 --> MCP4
  DS6["infer_observations<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS4 --> DS6
  DS6 --> MCP0
  MCP5["MCP: query_precomputed"]:::mcp
  DS6 --> MCP5
  DS6 --> MCP2
  DS7["llvm_ir<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS5 --> DS7
  DS7 --> MCP0
  DS7 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `plan` (1 task)

1. Load accepted language-build receipts, require this snapshot, and derive native analysis actions.
   Require a capture-backed `native_compile_database` on each materialized native receipt;
   missing capture raises before project preparation. Include captured native components from
   other build families and require unique project keys. A build-system database alone is not
   a substitute for this admitted capture.
2. Sort by root/build system and publish `accepted-cpp-plan.json` with topology counts. No actions
   is explicitly not-applicable, not a successful compiler coverage claim.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `plan.accepted_cpp_plan` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L3922`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L3922) |

### Step 2: `prepare` (1 task)

1. For each action recreate mutable source/build/replay staging and local checkpoints, preserving
   content-addressed evidence and ledgers. If an unsuccessful build has no workspace,
   retain a named blocked project instead of attempting analysis.
2. Verify workspace location, manifest schema, complete file-set equality and every file/artifact
   hash. Missing or changed accepted bytes raises; it is not an ordinary parser gap.
3. Copy the project's source and exact accepted recipe build directory. Names such as
   `src/build` and `src/target` do not exclude legitimate sources; only VCS metadata is ignored.
   For native and mixed-family captured components, verify and install their accepted compile
   database. The content-addressed `cpp-source-mapping/4` document binds source and retained build
   hashes, recipe directories, case snapshot and language-build provenance.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `prepare.projects` | **DET** | `1` / `cpp_build` | `plan.accepted_cpp_plan` | In-process / undeclared (`T-147`) · [`job.py#L4100`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4100) |

### Step 3: `catalog` (1 task)

1. Block unsuccessful or empty capture-backed native builds. Otherwise verify/reuse a catalog
   checkpoint keyed by build fingerprint, mapping, accepted compile/link identities and normalizer.
2. Locate and normalize compile commands, source paths, arguments and output paths; write the
   normalized database. Relative paths resolve from the accepted command directory; the recipe's
   exact source/build roots map to distinct scratch roots, including nonstandard build layouts.
   A filename suffix is never source admission. Directory plus arguments define command identity.
   Compiler options the replay tools do not know are dropped and precompiled-header wrappers are
   replaced; see [compiler options](../../operations/cpp-compiled-analysis.md). The catalog records
   `dropped_compiler_options`, `left_out_compiler_options` and `build_compilers`, and a dropped option
   that can set macros or include paths is a named gap.
   The mutable replay database is reconstructed from verified immutable commands on catalog reuse
   and before AST/IR branch reuse or execution; altered staging never becomes new authority.
   Changed immutable bytes or conflicting embedded command context reject before replay.
   Invalid/missing compile data during normalization yields `INVALID_COMPILE_DATABASE` and reasons.
3. Catalog accepted build objects/libraries/executables and normalize bounded captured link
   commands from the receipt's hash-verified `link_database`, not a guessed workspace filename.
   A valid empty link list is distinct from absent or malformed data. Publish immutable
   artifact/link/compile catalogs and counts, then checkpoint an eligible catalog. Downstream
   C++ scopes verify the database's embedded command context and retained build bytes, preserve
   the working directory, and rebase path operands without changing macro values.
   Account for every accepted input/output link pair: a missing input creates a named relationship
   gap even when other inputs in the same link row survive. Retain the valid edges.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `catalog.projects` | **DET** | `1` / `cpp_build` | `prepare.projects` | In-process / undeclared (`T-147`) · [`job.py#L4213`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4213) |

### Step 4: `binary` (1 task)

1. Invoke `tool-native-cpp` symbol inspection for usable projects. Per-artifact `nm`/`readelf`
   receipts must carry a valid `"tools"` subcommand mapping (and replay/catalog records validate
   `compile_unit_id` fail-closed), retaining exit, timeout, bounded stderr and truncation. Exit 2
   permits partial inspection results; other failed execution produces unavailable coverage.
   Missing/invalid `"tools"` or `compile_unit_id` records, missing subcommand receipts and omitted
   accepted artifacts fail closed into named reasons rather than empty clean coverage.
2. Index retained artifact metadata and bounded native symbol-table rows with containment edges.
   Do not assign original-source locations merely from symbol names.
3. Record/symbol/output cuts are explicit gaps. Failed inspection is not reusable complete empty
   symbol coverage; successful inspection with zero symbols remains valid.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `binary.projects` | **DET** | `1` / `cpp_analysis` | `catalog.projects` | In-process / undeclared (`T-147`) · [`job.py#L4353`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4353) |

### Step 5: `compiled` (1 task)

1. For a blocked project publish unavailable branch coverage without tool execution. A Windows build
   is always blocked here: `Windows build products are available, but Linux compiled analysis cannot
   replay a Windows build`.
2. Otherwise build project, build-action, source, compile-unit and output entities. Use explicit
   compile-output and captured link relationships for `COMPILES_TO` and `LINKS_INTO`.
3. If no exact compile/link relationship resolves, mark shard coverage partial and propagate the
   same reason through the branch, disposition and final summary.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `compiled.projects` | **CONTAINER** | `1` / `cpp_analysis` | `catalog.projects` | In-process / undeclared (`T-147`) · [`job.py#L4353`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4353) |

### Step 6: `infer` (1 task)

1. For a usable project, run `tool-infer` twice on the accepted normalized compile database, each time
   with `memory="4g"`, `OCAMLRUNPARAM="o=40"` and `--compaction-if-heap-greater-equal-to-GB 1`:
   `infer capture --keep-going --jobs 4`, then `infer analyze --jobs 1` with the per-procedure bounds
   `--pulse-max-heap 201326592` and `--timeout 60`. Both share one time limit of 20 seconds per
   distinct source file, at least 3,600 and at most 7,200 seconds. Capture may use half of it.
   When capture is cut off or fails after writing `capture.db`, the captured files are still analyzed.
   If analysis exits before writing `report.json` while `.infer_runstate.json` and `results.db`
   exist, run fallback `infer report --quiet` to salvage completed procedure observations while
   preserving the primary failure receipt. Retain both execution receipts, compile database, report,
   bounded logs and `stats.jsonl`.
2. Parse bounded report JSON; preserve timeout/OOM/exit/malformed-report reasons, incomplete
   per-file progress, and procedures stopped by `--pulse-max-heap` or `--timeout` or skipped for the
   size of their control-flow graph as explicit gaps. A run that stopped early names how many source
   files were captured and analyzed. Compare the captured-source count, from the log or else from
   `capture.db`, with unique accepted compile sources; missing or unequal counts prevent complete
   coverage.
3. Retain only diagnostics mapping to accepted source hashes, with bounded traces and scanner
   severity/category. Unresolved diagnostic paths are gaps; changed mapped source bytes raises.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `infer.projects` | **DET** | `1` / `application` | `catalog.projects` | In-process / undeclared (`T-147`) · [`job.py#L4353`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4353) |

### Step 7: `ir` (1 task)

1. For each usable catalog, check the branch checkpoint; select admitted seeds in seeded mode,
   otherwise clear stale subset replay state before invoking `tool-native-cpp` IR analysis.
2. Require usable per-translation-unit replay results in both modes. Exit 2 with explicit
   failed-unit receipts allows unaffected units to survive; unusable receipts or other failed
   executions produce unavailable branch coverage and cannot be checkpointed.
3. Parse bounded LLVM IR and publish function/call/control-flow and def-use context with source
   mappings in both modes, using the same debug-aware parser and source CFG replay. Retain
   TU/linkage identities, accepted source hashes and real debug positions, never exact TU line 1.
   Each IR or source-CFG file is read in its own process, limited to 120 seconds of processor time
   and 1,200 seconds of wall time. A file that reaches a limit is a gap; the others are still read.
   Instruction-detail bounds retain structural successors, dominance and bounded direct calls;
   omitted detail is named. Name missing/malformed/oversized output and ambiguous cross-unit
   callees; do not invent edges. Seeded mode retains its bounded neighborhood/ledger and
   incomplete scope. Parse/CFG failures remain retryable, unlike intentional neighborhood bounds.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `ir.projects` | **DET** | `1` / `cpp_analysis` | `catalog.projects` | In-process / undeclared (`T-147`) · [`job.py#L4353`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4353) |

### Step 8: `ast` (1 task)

1. Run after IR: seeded AST selection uses the IR-defined neighborhood and binds its handoff
   identity. Full mode clears stale seeded replay state.
2. Invoke bounded Clang AST replay for selected or full compile units; preserve per-unit failures
   rather than erasing successful siblings. Full mode uses no guessed source-name/namespace filter.
   The replay container gets 20 seconds per translation unit, at least 1,800 and at most 7,200.
3. Normalize bounded AST declarations/calls. Full-mode source admission uses accepted paths before
   applying the node-detail limit; both source exclusions and detail truncation are named gaps.
   Missing/malformed output is a failed unit, not an empty valid translation unit. Finalize seeded
   resolution only after parsing and observing the requested linkage. Callable declarations include
   functions, methods, conversions, constructors and destructors, each recorded under the name Clang
   gives it. Clang's AST names only the complete-object variant of a constructor or destructor
   (`C1`/`D1`), while the IR often defines only the base or deleting one (`C2`, `D0`/`D2`), so the
   replay requests, and a seed is resolved by, either spelling of the same mangled signature.
   Overloads and other classes are never joined by display name. A failed parse or genuinely absent requested function cannot create a
   reusable resolved-seed result. An unobserved function in a unit stopped at the node-detail limit
   instead keeps an `ast_detail_limit` reason and a named gap, without scanning beyond the cutoff.
   That valid bounded partial result is reusable at the same limit; changing the limit invalidates it.

Seeded IR joins and handoff keys use compile-unit plus compiler linkage identity, never an
overload's display name. Local definitions take precedence; cross-TU matches require unique
external linkage. Ambiguous callees remain scoped declarations with a gap. The handoff retains
display names separately, and AST output is filtered by its mangled identity after the compiler's
broader name query; absent linkage metadata retains a membership-uncertainty gap. Equal innermost
seed ranges are unresolved, not arbitrary overload choices.

AST `loc`/`range.begin` positions and dump-order file elision resolve against accepted source
records and their unchanged bytes. Header tokens retain header hashes and byte positions.
Missing/conflicting positions, ambiguous mappings and macro spelling/expansion alternatives
retain raw metadata and compile-unit scope without normalized locations, with
`ast_location_unresolved` gaps. No absent position becomes exact TU line 1.

Filename tracking is separate from that coordinate uncertainty. Following LLVM 18.1.3's
[`JSONNodeDumper`](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.3/clang/lib/AST/JSONNodeDumper.cpp),
each macro advances filename state through **spelling, then expansion**, in `loc`, range-begin
and range-end emission order. An omitted nested filename retains the preceding bare location's
state; `includedFrom` is not filename authority. The macro itself remains unlocated. Subsequent
file-elided foreign declarations are filtered before the node-detail budget, while accepted
transitions still require the existing cwd, source-hash, coordinate and custody checks. The
regressions for this rule are schema-derived fixtures, not claimed compiler recordings.

Node admission also retains the provenance of each supplied `loc`/`range` point, including both
macro branches, separately from the final stream filename. A node is excluded before detail
accounting only when every relevant branch is known foreign. Valid bare-point filename elision
uses the emitter state at that point; a missing/empty/malformed branch or unknown filename
prevents exclusion, as does any accepted source branch. Mixed and uncertain macros therefore
remain unlocated with their raw evidence and gaps. Neither `includedFrom` nor the final stream
filename establishes whole-node ownership. Filtering a foreign node does not prune its children
or skip filename-state advancement: accepted descendants can still use the detail budget.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `ast.projects` | **DET** | `1` / `cpp_analysis` | `catalog.projects`, `ir.projects` | In-process / undeclared (`T-147`) · [`job.py#L4353`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4353) |

### Step 9: `acceptance` (1 task)

1. Verify each branch's SQLite shard (`out/cpp_build_graph/`, `out/llvm_ir/`, `out/clang_ast/`,
   `out/infer_observations/`, `out/binary_symbols/`, `out/cpp_blocked_branches/`) and the zero-copy
   `cpp_case_material` directory clump (`kind="dir"`, `out/cpp_case_material/`), including AAA-scale
   seeded bounds (`seeded_bounds.unit_limit = 50000`, `function_limit = 200000`,
   `block_limit = 1000000` under [T-5275](../../TODO.md)) that prevent silent translation-unit
   truncation on multi-project native builds.
2. Write `cpp-compiled-summary.json` under `out/cpp_plan_and_summary/` with project/branch counts
   and deduplicated reasons, stream canonical `appsec-review/producer-gap/1` records to
   `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_cpp_compiled_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically
   flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `compiled.projects`, `ast.projects`, `ir.projects`, `infer.projects`, `binary.projects` | In-process / undeclared (`T-147`) · [`job.py#L4428`](../../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4428) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `binary_symbols` | `binary` | `appsec-review/retrieval-index/2` | `indexed` | `compiled` | `find`, `trace` |
| `clang_ast` | `ast` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `find`, `search` |
| `cpp_blocked_branches` | `acceptance` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `coverage` |
| `cpp_build_graph` | `compiled` | `appsec-review/retrieval-index/2` | `indexed` | `build` | `find`, `trace` |
| `cpp_case_material` | `prepare` | `application/octet-stream` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `cpp_plan_and_summary` | `acceptance` | `appsec-review/cpp-compiled-analysis/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `infer_observations` | `infer` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `find`, `query_precomputed`, `search` |
| `llvm_ir` | `ir` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `find`, `trace` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `lane` | `cpp` |
| `seeded_bounds.block_limit` | `1000000` |
| `seeded_bounds.function_limit` | `200000` |
| `seeded_bounds.include_scan_files` | `25000` |
| `seeded_bounds.unit_limit` | `50000` |

### Epistemic Gaps & Fail Gates

Legacy reasons stream to `gaps.jsonl` as `appsec-review/producer-gap/1` (`producer_reported_gap`)
under [interchange](../../architecture/job-interchange.md), with default non-retryable metadata, not
advisory status.

- Input absent/failed: unbuilt planned projects, failed builds, empty captured native database and
  invalid/missing produced compile data during catalog normalization. A materialized native receipt
  lacking the required capture-backed database instead fails planning in `native_analysis_actions`;
  it is not a successful gap publication.
- Tooling failure: AST/IR/binary exit/timeout/OOM, failed replay units, missing/invalid AST, IR,
  binary or Infer reports, Infer capture-count absence/mismatch and unsupported output parsing.
- Coverage missing: no exact compile/link relation, ambiguous cross-unit IR callee, unresolved
  Infer path and seeded selection/no-seed/neighborhood limits (`unit_limit = 50000`,
  `function_limit = 200000`, `block_limit = 1000000`). Inspect branch coverage and seeded ledgers
  as well as canonical outcomes. Named presentation limits do not establish completeness outside
  the retained detail.
- Workspace/artifact/source hash violations raise. The execution-safety policy can stop a tool
  failure before fallback gap publication.

Every cause must be checked against a specific walk's approved expected list; build success alone
does not approve analysis loss.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_language_build`, `job_target_catalog`, and optional
   `job_evidence_collection` `current` attempt bindings, workspace/source hashes and captured
   native-component databases with planned project identities and prepared mappings.
2. **B. Independent comparison:** Count native compile and link rows, artifacts and per-unit replay
   outcomes independently. Compare AST/IR records and sampled source locations, Infer capture and
   diagnostic counts, and raw binary symbol counts with retained indexed prefixes.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes, reconcile
   every branch coverage row and seeded ledger, account for omitted slices and partial siblings,
   and compare causes with the expected list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with compile identities and per-branch counts/dispositions. No live compiler acceptance is
   asserted by this page.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_cpp_compiled_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and upstream
`current` attempt bindings match. Topological `--restart-from-job` unlinks `current` on
`job_cpp_compiled_analysis` and all transitive descendants (`job_cpp_symbol_index`,
`job_clang_static_analysis`, `job_cpg_analysis`, `job_cbmc_analysis`, `job_code_graph_index`, and
downstream consumers) while keeping valid upstream `*/current` symlinks and historical
`attempt_<NNNN>` directories intact; any rerun executes `prepare.projects` and all enabled
compiler/analyzer branches in a fresh `attempt_<NNNN>/` directory without salvaging branch or unit
checkpoints across attempts, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`.

Historical catalogs cannot retroactively recover lost cwd/link context; regenerate them from
published build receipts. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[cpp-compiled-analysis](../../operations/cpp-compiled-analysis.md#tuning-and-whole-job-recovery-job_cpp_compiled_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_cpp_compiled_analysis/test_cpp_compiled_analysis_graph.py` |
| `live` | `tests/live/test_seeded_clang_live.py` |
| `unit` | `tests/unit/job_cpp_compiled_analysis/test_clang_cfg.py`<br>`tests/unit/job_cpp_compiled_analysis/test_compile_and_replay.py`<br>`tests/unit/job_cpp_compiled_analysis/test_contract.py`<br>`tests/unit/job_cpp_compiled_analysis/test_job_pipeline.py`<br>`tests/unit/job_cpp_compiled_analysis/test_seeded_compiled.py`<br>`tests/unit/job_cpp_compiled_analysis/test_seeded_ir_and_record.py`<br>`tests/unit/job_cpp_compiled_analysis/test_terminal_gap.py`<br>`tests/unit/job_cpp_compiled_analysis/test_binary_and_infer_repairs.py` |
