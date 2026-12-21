---
title: "job_clang_static_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_clang_static_analysis"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# job_clang_static_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_clang_static_analysis.md`](../../operations/job_clang_static_analysis.md) | **PDF Edition:** [`job_clang_static_analysis.pdf`](../pdf/job_clang_static_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_clang_static_analysis` (`clang_static_analysis`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `scanners and evidence collection` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `4`) |
| **Accepted Inputs** | 18 artifacts (11 required, 7 optional) from 3 upstream producer(s) |
| **Published Datasets** | 4 datasets (2 indexed, 2 artifact-only) |
| **Downstream Consumers** | 15 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `observations` / `coverage`, `find`, `query_dataset_inventory`, `query_precomputed`, `search` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_cpp_compiled_analysis` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Run clang-tidy and Clang's static analyzer over supported accepted compile units and retain
source-bound diagnostics, notes and fix-it presence. This supplies scanner judgments for later
review and graph corroboration, not confirmed vulnerabilities. Seeded mode covers only selected
translation units and explicitly labels diagnostics relative to seeds and their known neighborhood.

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
    UP1["job_cpp_compiled_analysis<br/>8 artifacts (2 req / 6 opt)<br/>cpp_build_graph, clang_ast +6"]:::up
    UP2["job_evidence_collection<br/>3 artifacts (2 req / 1 opt)<br/>static_tool_observations, static_tool_evidence +1"]:::up
  end

  subgraph JOB["job_clang_static_analysis (3 steps · 3 tasks)"]
    ENGINE["job_clang_static_analysis<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_cbmc_analysis<br/>1 artifact(s)"]:::down
    DN1["job_code_graph_index<br/>4 artifact(s)"]:::down
    DN2["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN3["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN4["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN5["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN6["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN7["job_openvex_export<br/>1 artifact(s)"]:::down
    DN8["job_owasp_control_assessment<br/>2 artifact(s)"]:::down
    DN9["job_poc_generation<br/>2 artifact(s)"]:::down
    DN10["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN11["job_review_data_indexing<br/>4 artifact(s)"]:::down
    DN_MORE["+3 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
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

  subgraph S_load["Step: load"]
    T0["accepted_cpp<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_analyze["Step: analyze"]
    T1["scopes<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
  T0 --> T2
  T1 --> T2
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
  PS1["Step: analyze"]:::step
  DS0["clang_static_observations<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS0
  MCP0["MCP: find"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_precomputed"]:::mcp
  DS0 --> MCP1
  MCP2["MCP: search"]:::mcp
  DS0 --> MCP2
  DS1["clang_static_raw<br/>application/json<br/>(protected)"]:::art
  PS1 --> DS1
  MCP3["MCP: coverage"]:::mcp
  DS1 --> MCP3
  MCP4["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP4
  DS2["clang_static_scope_coverage<br/>appsec-review/cpp-index-coverage/1<br/>(indexed)"]:::idx
  PS0 --> DS2
  DS2 --> MCP3
  DS3["clang_static_summary<br/>appsec-review/clang-static-analysis-handoff/1<br/>(artifact_only)"]:::art
  PS0 --> DS3
  DS3 --> MCP3
  DS3 --> MCP4
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve `cpp_case_material` (`kind="dir"`), `cpp_plan_and_summary`, `catalog_documents`, and
   optional scanner seed `Artifact`s via `Job.consumes` (`ctx.inputs(...)`, `ctx.dir_inputs(...)`,
   `ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`. Verify compile
   databases, source mappings and target snapshot; preserve failed or commandless projects as
   unavailable cases.
2. Freeze planned scope identities; no build is repeated by this job. Seeded translation-unit
   selection uses the AAA-scale `seeded_bounds.unit_limit = 50000` default ([T-5275](../../TODO.md))
   so multi-project C/C++ builds are not silently truncated at small-repo unit caps.

Every normalized compile command already requires exactly one source entry in the compiled
producer's accepted mapping (`normalize_compile_db`). `prepare.projects` constructs that mapping
from materialized files; a missing command source makes `catalog.projects` report
`INVALID_COMPILE_DATABASE`, which `accepted_cpp_scopes` excludes as unavailable. After a successful
catalog, scope loading re-verifies mapped source bytes. Thus a compile row without an accepted
source is not a supported partial Clang input: the pre-execution guard remains fail-closed, with
no unadmitted-source execution or blanket integrity catch. Focused units exercise real prepare,
catalog and scope functions; they do not claim a live end-to-end acceptance run.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_cpp` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L939`](../../../src/appsec_review/jobs/job_clang_static_analysis/job.py#L939) |

### Step 2: `analyze` (1 task)

1. Re-read and compare scope sets. Partition supported compile commands; do not launch scopes
   containing only unsupported inputs. In seeded mode, derive an admitted seed plan and the
   compiled-analysis neighborhood per scope.
2. Bind scope, adapter, settings, tool and optional seed/neighborhood identities to a checkpoint.
   Reuse only verified matching evidence. With no seeds or selected supported rows, run no engine
   and preserve the seeded ledger's omissions.
3. Invoke both engines through `tool-clang-static-analysis`, each in its own scratch directory
   with a file-size ceiling and the accepted compile working directory. Clang-tidy uses an explicit
   non-inheriting configuration and clears default checks before applying the central selection;
   target `.clang-tidy` files do not select checks. On tool/image exception, timeout, OOM or truncated streams/output,
   discard that engine's result and record why. A failed exit is discarded except seeded per-unit failure reports allow
   successful units to survive.
4. Read bounded JSON diagnostics and per-unit results. Preserve parse/diagnostic-cap reasons.
   The wrapper drains output incrementally and bounds retained diagnostics before aggregation,
   not after buffering all units. Resolve each diagnostic span to physical accepted bytes;
   reject malformed optional spans, and drop out-of-range primary coordinates with a reason.
   Publish observations, accepted source entities and `OBSERVED_AT` edges, including notes,
   reported severity and fix-it flag. Cross-file notes/ranges carry resolving accepted hashes and
   spans or an explicit unresolved gap. Report trace counts/cuts through graph projection.
5. In seeded mode classify placement and record failed/unresolved seeds; never claim whole-scope
   coverage. Publish an observations shard and coverage row. Save full-mode results, but do not
   checkpoint seeded results with engine or translation-unit failures. Missing/malformed, omitted
   or duplicated per-file outcomes cannot be replaced by aggregate zero-exit success: affected
   seeds are unresolved (`not_run`), and incomplete outcomes are not checkpointed in either mode.
   Successful outcomes and positive diagnostics from unaffected files remain usable. With no
   verified successful file outcome across the executed engines, coverage is unavailable.

Per-unit outcome `compile_unit_id` is the SHA-256 of canonical UTF-8 JSON (sorted keys, compact
separators, unescaped Unicode, trailing newline) containing `schema` with value
`appsec-review/clang-compile-unit/1`, `directory`, `file`, `arguments` and `source_sha256`.
The selected row supplies the rebased directory/arguments and the admitted source mapping supplies
the source hash. The reader and standalone wrapper derive the same identity; it is not an ordinal
or a filename/count approximation. Identical contexts execute once, but distinct command or cwd
variants of a shared source each require exactly one matching outcome. Duplicate, missing,
unexpected or path-mismatched identities block checkpointing and leave the affected seeds unresolved.
Clang-tidy gets a one-row standard compilation database per selected context (without the adapter's
extra source-hash field); otherwise it could load all commands for a shared filename on every call.
Adapter identity `/9` also invalidates pre-byte-range checkpoints; old output is not rewritten or upgraded.

LLVM 18 diagnostic-level notes precede flat path events/control/pop-up pieces in the retained
trace; event depth preserves call nesting. Piece ranges and bounded control-edge spans resolve
against admitted source hashes and bytes. `trace_length`, `trace_retained_count` and
`trace_omissions` distinguish the shared 256-piece cut from the per-retained-piece 16-range/edge
and 4096-character cuts. Malformed arrays, nested call objects and inconsistent counts are not
complete output. The fixtures and hard pre-live image/acceptance gap are described in
[Operating Clang static analysis](../../operations/clang-static-analysis.md).
Inclusive plist range endpoints are resolved using the boundary after the reported byte, not
diagnostic-point validation. Starts/diagnostic points remain strict, so continuation-byte starts
and split-character or out-of-source ends stay unresolved. Graph projection retains the exact
upstream omission counters separately from any additional display-step clipping.

Seeded placement retains every compiled-analysis function identity associated with a physical
seed; repeated header definitions in different translation units are not reduced to one name.
Range-width selection is per reported compile-unit identity, never a way to select a TU.
Current diagnostic records do not identify their compiling TU, so multiple innermost candidates
produce `function: null`, sorted `function_candidates`, and an explicit `function_ambiguity`.
`in_seed_function` and `seeds` assert only associations shared by all candidates; associations
valid for only some candidates remain in `candidate_seeds` with `in_neighborhood` placement.
Direct `at_seed` matches remain valid regardless of function ambiguity. Legacy single-function
handoffs keep their unambiguous placement.

The seeded checkpoint identity includes all seed-function memberships, ranges, depths and
reported compile-unit identities. Reordered or duplicate seed-function rows are equivalent;
adding/removing an identity or changing its scope invalidates reuse. The consumer implementation
identity is versioned so older last-wins placement is not reused.
It also includes selected seeds' source-observation identities and all output-affecting omitted,
outside-database and unlocated population counts. Changing those refreshes the ledger even when
selected locations are unchanged. Reordering the same identities is equivalent. Distinct scope
identities and non-reused execution generations write separate evidence directories, preserving
previous wrapper, stream and ledger bytes even when incomplete outcomes are retried.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `analyze.scopes` | **DET** | `1` / `application` | `load.accepted_cpp` | In-process / undeclared (`T-147`) · [`job.py#L947`](../../../src/appsec_review/jobs/job_clang_static_analysis/job.py#L947) |

### Step 3: `acceptance` (1 task)

1. Verify per-scope SQLite shards under `out/clang_static_observations/` and unavailable-scope
   coverage under `out/clang_static_scope_coverage/` alongside raw tool outputs in
   `out/clang_static_raw/` ([python and retrieval](../../architecture/python-and-retrieval.md)).
2. Write `clang-static-analysis-summary.json` under `out/clang_static_summary/` with upstream
   attempt bindings, per-scope results, observation counts and reasons, stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_clang_static_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically
   flip `current -> attempt_<NNNN>`. Summary counts distinguish analyzed and not-applicable scopes.
   Unsupported-only scopes retain `SKIPPED_NA`, identity and input decisions in the summary and an
   empty scope shard's producer metadata. They create neither an unavailable-input row nor a
   fictitious complete-analysis row. No runnable scopes and no unavailable cases is `NOT_APPLICABLE`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.accepted_cpp`, `analyze.scopes` | In-process / undeclared (`T-147`) · [`job.py#L974`](../../../src/appsec_review/jobs/job_clang_static_analysis/job.py#L974) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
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
| `clang_static_observations` | `analyze` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `find`, `query_precomputed`, `search` |
| `clang_static_raw` | `analyze` | `application/json` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `clang_static_scope_coverage` | `acceptance` | `appsec-review/cpp-index-coverage/1` | `indexed` | `observations` | `coverage` |
| `clang_static_summary` | `acceptance` | `appsec-review/clang-static-analysis-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `clang_analyzer_checkers` | `[7 items]` |
| `clang_tidy_checks` | `[6 items]` |
| `max_diagnostics_per_scope` | `10000` |
| `max_output_bytes` | `16777216` |
| `seeded_bounds.include_scan_files` | `25000` |
| `seeded_bounds.unit_limit` | `50000` |
| `workers` | `4` |

### Epistemic Gaps & Fail Gates

This producer's text reasons stream to `gaps.jsonl` as `appsec-review/producer-gap/1`
(`producer_reported_gap`) through [interchange](../../architecture/job-interchange.md). Their default
non-retryable metadata is not advisory classification.

- Input absent/failed: unavailable compiled catalog, missing commands or upstream failure.
  Unsupported units are `SKIPPED_NA`, not failed Clang coverage.
- Tooling failure: unavailable tool/image, timeout, OOM, nonzero engine exit, and seeded per-unit
  failures; malformed/missing JSON is an adapter/output failure.
- Coverage missing: execution/output/diagnostic bounds; diagnostic path outside accepted source;
  invalid physical spans, unresolved trace locations/ranges and missing per-file outcome records;
  no seeds, unselected/unsupported seed units, missing known neighborhood and unresolved seed
  dispositions. Seeded coverage stays partial, or unavailable when every executed engine failed.
- Changed accepted mappings/database or matching checkpoint artifacts raises an integrity error.
  The execution-safety policy may stop at a tool failure before the fallback gap is published.

Read [jobs and runtime](../../architecture/jobs-and-runtime.md) separately from coverage. None of
these reasons is automatically expected in a walk.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_cpp_compiled_analysis` and `job_target_catalog` `current`
   attempt bindings and source/compile hashes, supported command set, and, for seeded mode, seed
   identities and neighborhood provenance.
2. **B. Independent comparison:** Count diagnostics in each raw engine JSON under
   `out/clang_static_raw/` before normalization; reconcile accepted versus dropped locations against
   source bytes, traces and fix-it flags. Compare executed translation-unit lists and per-seed
   placement with the input plan.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes by code and
   retained reason; compare failures to receipts and parser outputs, and seeded omissions to the
   ledger. Record the cost of any user-approved expected cause.
4. **D. Baseline:** At authorized acceptance, save `stepwise.py accept`, corpus namespace and baseline
   with per-engine diagnostic/coverage counts and seed disposition counts. No live engine run is
   claimed here.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_clang_static_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and upstream
`current` attempt bindings match. Topological `--restart-from-job` unlinks `current` on
`job_clang_static_analysis` and all transitive descendants while keeping valid upstream `*/current`
symlinks and historical `attempt_<NNNN>` directories intact; any rerun executes all selected scopes
inside a fresh `jobs/job_clang_static_analysis/default/attempt_<NNNN>/` directory without reading
another attempt's scope checkpoint ([analyzer attempt scopes](../../operations/analyzer-attempt-scopes.md)), seals
`out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`. Generated
task/tool bindings remain [T-147](../../TODO.md); this is deterministic tool execution, not model
inference. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[clang-static-analysis](../../operations/clang-static-analysis.md#tuning-and-whole-job-recovery-job_clang_static_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | `tests/live/test_seeded_clang_live.py` |
| `unit` | `tests/unit/job_clang_static_analysis/test_diagnostic_fidelity.py`<br>`tests/unit/job_clang_static_analysis/test_outcomes_and_reuse.py`<br>`tests/unit/job_clang_static_analysis/test_plist_fidelity.py`<br>`tests/unit/job_clang_static_analysis/test_source_admission.py`<br>`tests/unit/job_clang_static_analysis/test_clang_static_analysis.py`<br>`tests/unit/job_clang_static_analysis/test_clang_static_tool.py`<br>`tests/unit/job_clang_static_analysis/test_contract.py`<br>`tests/unit/job_clang_static_analysis/test_seeded_clang_static.py`<br>`tests/unit/job_code_graph_index/test_producers.py::test_diagnostic_rows_empty_filtering_sorting_and_truncation`<br>`tests/test_analyzer_attempt_scopes.py` |
