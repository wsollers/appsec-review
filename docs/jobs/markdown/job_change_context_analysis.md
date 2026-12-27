---
title: "job_change_context_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_change_context_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_change_context_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 1 — Acquire | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_change_context_analysis.md`](../../operations/job_change_context_analysis.md) | **PDF Edition:** [`job_change_context_analysis.pdf`](../pdf/job_change_context_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_change_context_analysis` (`change_context_analysis`) |
| **Stage / Subsystem** | Stage 1 (Acquire) / `scanners and evidence collection` |
| **Execution Mode** | Index + Deterministic |
| **Steps / Tasks** | 4 steps / 9 tasks (max workers: `1`) |
| **Accepted Inputs** | 17 artifacts (11 required, 6 optional) from 3 upstream producer(s) |
| **Published Datasets** | 4 datasets (1 indexed, 3 artifact-only) |
| **Downstream Consumers** | 12 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `history` / `coverage`, `query_change_context`, `query_dataset_inventory`, `query_precomputed` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_tree_sitter_ast` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Which accepted changes and ownership/review/deployment patterns deserve closer inspection?
This job combines source history with optional source-scoped records to rank files, functions
and components while retaining missing-signal coverage. It refuses to call a fast review,
concentrated ownership, absent associated tests or a high priority score a vulnerability finding.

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
    UP1["job_tree_sitter_ast<br/>6 artifacts (2 req / 4 opt)<br/>tree_sitter_ast, tree_sitter_coverage +4"]:::up
    UP2["job_source_history_analysis<br/>4 artifacts (2 req / 2 opt)<br/>history_signals, history_documents +2"]:::up
  end

  subgraph JOB["job_change_context_analysis (4 steps · 9 tasks)"]
    ENGINE["job_change_context_analysis<br/>Mode: Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>3 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>3 artifact(s)"]:::down
    DN2["job_independent_review_club<br/>2 artifact(s)"]:::down
    DN3["job_inference_security_review<br/>3 artifact(s)"]:::down
    DN4["job_lean_finding_verification<br/>3 artifact(s)"]:::down
    DN5["job_poc_generation<br/>3 artifact(s)"]:::down
    DN6["job_remediation_planning<br/>3 artifact(s)"]:::down
    DN7["job_review_data_indexing<br/>4 artifact(s)"]:::down
    DN8["job_review_package_assembly<br/>3 artifact(s)"]:::down
    DN9["job_review_prioritization<br/>2 artifact(s)"]:::down
    DN10["job_security_tagging<br/>4 artifact(s)"]:::down
    DN11["job_source_only_judgment<br/>3 artifact(s)"]:::down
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
    T0["accepted_history<br/>[DET] W0 · 1w · application"]:::DET
    T1["external_sources<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_attribute["Step: attribute"]
    T2["fix_on_fix<br/>[DET] W1 · 1w · application"]:::DET
    T3["line_attribution<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_analyze["Step: analyze"]
    T4["change_signals<br/>[DET] W2 · 1w · application"]:::DET
    T5["unit_signals<br/>[DET] W3 · 1w · application"]:::DET
    T6["rank<br/>[DET] W4 · 1w · application"]:::DET
  end
  subgraph S_publish["Step: publish"]
    T7["index_change_context<br/>[INDEX] W5 · 1w · application"]:::INDEX
    T8["publish_handoff<br/>[SEAL] W6 · 1w · application"]:::SEAL
  end
  T1 --> T4
  T5 --> T6
  T4 --> T5
  T3 --> T5
  T2 --> T5
  T0 --> T2
  T0 --> T3
  T0 --> T1
  T6 --> T7
  T7 --> T8
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: attribute"]:::step
  PS1["Step: load"]:::step
  PS2["Step: publish"]:::step
  DS0["change_context<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS0
  MCP0["MCP: query_change_context"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_precomputed"]:::mcp
  DS0 --> MCP1
  DS1["change_context_documents<br/>appsec-review/change-context-analysis/1<br/>(artifact_only)"]:::art
  PS2 --> DS1
  MCP2["MCP: coverage"]:::mcp
  DS1 --> MCP2
  MCP3["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP3
  DS2["change_context_tool_io<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS0 --> DS2
  DS2 --> MCP2
  DS2 --> MCP3
  DS3["operator_exports<br/>application/json<br/>(protected)"]:::art
  PS1 --> DS3
  DS3 --> MCP2
  DS3 --> MCP3
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (2 tasks)

1. Require the accepted catalog and matching snapshot. Source history is required when enabled;
   when disabled and unsupplied, retain `source_history_unavailable` and the explicit no-history
   path instead of reading a floating publication or manufacturing history. Verify every supplied
   history artifact and its accepted result.
2. Split history into its existing source lanes. Reuse accepted normalized changes, message
   classifications and GitHub facts; recompute lifetime ownership from all **walked** raw
   commits, not just the recent window. Name truncated/shallow lifetime coverage.
3. Choose review records by configured mode: explicit export, deny, acquired source-scoped
   export, or accepted GitHub enrichment. Do not query a review host here.
4. Load configured deployment/organization exports only beneath repository storage and outside
   the target, with matching pins and byte/record bounds. Reject ambiguous global review or
   deployment attribution across multiple sources; preserve unavailable reasons.
5. Validate the configured time zone and test-association policy; retain bounded normalized
   records and protected raw export copies without treating missing data as empty trusted data.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_history` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| W1 | `load.external_sources` | **DET** | `1` / `application` | `load.accepted_history` | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |

### Step 2: `attribute` (2 tasks)

1. Select exact, size-bounded files in descending churn order up to the attribution-file bound.
   Resolve optional consumed Tree-sitter `Artifact`s (`tree_sitter_acceptance` and
   `tree_sitter_node_shards` via `Job.consumes` from `jobs/job_tree_sitter_ast/*/current/out/`) for
   the same snapshot; validate source hashes and spans before mapping surviving lines to innermost
   functions.
2. Run bounded Git blame and pseudonymize authors. Record unreliable or absent function mapping
   separately from file ownership. The current blame command names `HEAD`; do not infer that
   an independently moved checkout was revalidated solely from an old history publication.
3. For classified non-bulk fixes deleting lines, bound candidate fix/path checks. Diff against
   the first parent, retain bounded old-line hunks, and blame those parent ranges.
   Keep at most 200 hunks per check, recording candidate/checked/omitted hunk counts and
   `fix_on_fix_hunk_bound_reached`; a bounded prefix is not complete fix-on-fix coverage.
4. Count repeated repairs only when prior lines resolve to a known earlier fix within the
   configured interval; preserve outside-window/unclassified lines and execution failures.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `attribute.fix_on_fix` | **DET** | `1` / `application` | `load.accepted_history` | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| W1 | `attribute.line_attribution` | **DET** | `1` / `application` | `load.accepted_history` | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |

### Step 3: `analyze` (3 tasks)

1. Compute change-level scope-sprawl, review timing/approval, local-time schedule, deployment
   proximity and test-association facts using explicit records and configured thresholds.
   Unknown approvals, unmatched deployments and absent tests are not invented evidence.
2. Aggregate changes to files/components; add lifetime ownership concentration and organization
   status only where known. Function ownership uses surviving-line authorship, not whole-file
   commit ownership. Link history hotspot scores only when identities/spans match.
3. Rank each source and scope independently with configured weights, normalization, missing
   signals and coverage. Do not zero-fill unavailable metrics or globally normalize separate
   repositories.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `analyze.change_signals` | **DET** | `1` / `application` | `load.external_sources` | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| W3 | `analyze.unit_signals` | **DET** | `1` / `application` | `analyze.change_signals`, `attribute.line_attribution`, `attribute.fix_on_fix` | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| W4 | `analyze.rank` | **DET** | `1` / `application` | `analyze.unit_signals` | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |

### Step 4: `publish` (2 tasks)

1. Fingerprint and build a `change-context` SQLite shard under `out/change_context/` (`history`
   index). Bound indexed top files/functions/components and supporting changes.
2. Add resolving file/function locations, supporting change/review/deployment entities and
   `DERIVED_FROM` relations; include coverage rows for each unavailable source or attribution area.
3. Write `change-context.json` under `out/change_context_documents/`, retaining tool I/O
   (`out/change_context_tool_io/`) and operator export copies (`out/operator_exports/`).
4. Publish no-history coverage as `SKIPPED_NA` with reasons when no gap was named; when history is
   missing because of a gap, the status follows that gap. Stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_change_context_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`. Attach retry dispositions for execution-failure
   reasons; framework identity/publication errors reject.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `publish.index_change_context` | **INDEX** | `1` / `application` | `analyze.rank` | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| W6 | `publish.publish_handoff` | **SEAL** | `1` / `application` | `publish.index_change_context` | In-process / undeclared (`T-147`) · [`job.py#L110`](../../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | `required` | `reject` |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | `optional` | `gap` |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `change_context` | `publish` | `appsec-review/retrieval-index/2` | `indexed` | `history` | `query_change_context`, `query_precomputed` |
| `change_context_documents` | `publish` | `appsec-review/change-context-analysis/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `change_context_tool_io` | `attribute` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `operator_exports` | `load` | `application/json` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `deployments` | `{5 keys}` |
| `organization.enabled` | `false` |
| `organization.export_path` | `` |
| `organization.export_sha256` | `` |
| `ownership.bus_factor_share` | `0.5` |
| `ownership.dominant_owner_share` | `0.5` |
| `ownership.line_attribution_max_file_bytes` | `1048576` |
| `ownership.line_attribution_max_files` | `20000` |
| `priority_weights` | `{11 keys}` |
| `ranking_top_components` | `100` |
| `ranking_top_files` | `200` |
| `ranking_top_functions` | `200` |
| `repeated_repairs.fix_on_fix_max_checks` | `5000` |
| `repeated_repairs.min_fix_changes` | `4` |
| `repeated_repairs.window_days` | `60` |
| `review.export_path` | `` |
| `review.export_sha256` | `` |
| `review.fast_review_seconds` | `300` |
| `review.source` | `github_enrichment` |
| `schedule.business_hours_end` | `18:00` |
| `schedule.business_hours_start` | `08:00` |
| `schedule.time_zone` | `` |
| `schedule.weekend_days` | `saturday, sunday` |
| `scope_sprawl.min_churn_lines` | `400` |

### Epistemic Gaps & Fail Gates

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, converting legacy
strings to `producer_reported_gap`, `retryable=False`. Publication additionally creates `GAP`
dispositions for reasons ending `_execution_failed`; those are distinct retry accounting, not a
blanket retry flag for all missing inputs. See [interchange](../../architecture/job-interchange.md).

| Where | Reasons and coverage cost |
| --- | --- |
| `load.accepted_history` | Upstream history gaps, `history_source_unavailable`, `lifetime_history_truncated`, `lifetime_history_shallow`; publication adds `git_history_unavailable` if no bound history exists. |
| `load.external_sources` review branch | `review_records_disabled`, `review_export_source_ambiguous`, `review_records_unavailable`, `review_records_partial`, or export-admission reasons; no review record is not proof of a direct push. |
| `sources.load_export` | For review/deployment/organization: disabled, unpinned, outside repository, inside target, missing, oversized, hash-mismatched or invalid export. These make the source unavailable. |
| External normalization/schedule | `deployment_export_source_ambiguous`, `deployment_events_rejected`, `organization_members_rejected`, `time_zone_not_configured`, `time_zone_database_unavailable`, `test_association_disabled`; invalid source schemas retain their export-invalid reasons. |
| `attribute.line_attribution` | `line_attribution_bound_reached`, `function_spans_unavailable:tree_sitter_not_accepted`, `function_mapping_unreliable`, `line_attribution_execution_failed`. |
| `attribute.fix_on_fix` | `fix_on_fix_disabled`, `fix_on_fix_bound_reached`, `fix_on_fix_hunk_bound_reached`, `fix_on_fix_execution_failed`; unclassified prior lines remain a count, not confirmed repeated repairs. |
| `analyze.change_signals` | `deployment_commit_not_in_history`, `review_records_missing_for_changes`; per-record unavailable fields retain their own explanation. |

Missing required enabled history/catalog, wrong snapshots, changed artifacts and malformed shared
authority can raise rather than publish. Source-local load errors are contained only where the
multi-source handler explicitly does so. Disabled exports and absent time zones are understood
limitations, not automatically authorized expected gaps in a walk.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_source_history_analysis`, `job_target_catalog`, and
   optional `job_tree_sitter_ast` `current` attempt bindings with the claim. Verify export pins,
   source association and `out/operator_exports/` copies; a supplied but ambiguous global export
   must not be assigned to every repository.
2. **B. Independent comparison:** Recompute a repeated-fix window, one ownership share and
   one review's approval timing from raw accepted changes/review records. Compare attributed
   line/function counts with independent blame and source spans; check deployment timestamps
   and the explicit time zone. List fields not independently verified.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records by
   reason/source and compare source coverage with available exports/history. Missing signals must
   reduce reported coverage. Stop for causes outside the walk's expected list, including
   policy-disabled but relevant sources.
4. **D. Baseline:** Use `stepwise.py accept` after the checks; record corpus namespace and saved
   per-source baseline of record counts, ranking populations, coverage and export identities.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_change_context_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (including export pins, up to compatible `[operational.*]` tuning),
`input_identity`, and upstream `current` attempt bindings match
([jobs and runtime](../../architecture/jobs-and-runtime.md)). Topological `--restart-from-job` unlinks
`current` on `job_change_context_analysis` and all transitive descendants while preserving
historical `attempt_<NNNN>` directories and valid upstream `*/current` symlinks; a rerun executes
all steps in a fresh `attempt_<NNNN>/` directory, seals `out/` read-only (`chmod a-w`), and
atomically flips `current -> attempt_<NNNN>`. Unlike source history, this job installs no
additional `input_identity` probe for live Git metadata or export-file freshness; an executing
loader still checks the pin. Configured export-pin changes require a newly frozen configuration,
not rewriting a sealed run. See [job-local operational tuning](../../operations/job-tuning.md) and
[change-context-analysis](../../operations/change-context-analysis.md#tuning-and-whole-job-recovery-job_change_context_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_change_context_analysis/test_change_context_graph.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_change_context_analysis/test_regressions.py`<br>`tests/unit/job_change_context_analysis/test_attribution.py`<br>`tests/unit/job_change_context_analysis/test_contract.py`<br>`tests/unit/job_change_context_analysis/test_handlers.py`<br>`tests/unit/job_change_context_analysis/test_metrics.py`<br>`tests/unit/job_change_context_analysis/test_settings_and_sources.py`<br>`tests/unit/runtime/test_wave3_contracts.py`<br>`tests/test_analyzer_attempt_scopes.py` |
