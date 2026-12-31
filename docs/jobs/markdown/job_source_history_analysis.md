---
title: "job_source_history_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_source_history_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_source_history_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 1 — Acquire | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_source_history_analysis.md`](../../operations/job_source_history_analysis.md) | **PDF Edition:** [`job_source_history_analysis.pdf`](../pdf/job_source_history_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_source_history_analysis` (`source_history_analysis`) |
| **Stage / Subsystem** | Stage 1 (Acquire) / `scanners and evidence collection` |
| **Execution Mode** | Index + Deterministic |
| **Steps / Tasks** | 4 steps / 17 tasks (max workers: `1`) |
| **Accepted Inputs** | 10 artifacts (9 required, 1 optional) from 2 upstream producer(s) |
| **Published Datasets** | 4 datasets (1 indexed, 3 artifact-only) |
| **Downstream Consumers** | 14 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `history` / `coverage`, `find`, `query_dataset_inventory`, `query_precomputed`, `search`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_target_catalog` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Where does the accepted source's change history suggest concentrating review attention? This
job publishes source-bound churn, ownership, complexity and fix-pattern signals, per-source
Security Instability Index rankings, and weaker change-log context. It refuses to interpret a
hotspot score, fix label, missing history or absent symbol as vulnerability evidence or a clean
security result.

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
    UP1["job_review_intake<br/>3 artifacts (2 req / 1 opt)<br/>model_preflight, binary_evidence +1"]:::up
  end

  subgraph JOB["job_source_history_analysis (4 steps · 17 tasks)"]
    ENGINE["job_source_history_analysis<br/>Mode: Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_change_context_analysis<br/>4 artifact(s)"]:::down
    DN1["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN2["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN3["job_independent_review_club<br/>2 artifact(s)"]:::down
    DN4["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN5["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN6["job_poc_generation<br/>2 artifact(s)"]:::down
    DN7["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN8["job_review_data_indexing<br/>4 artifact(s)"]:::down
    DN9["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN10["job_review_prioritization<br/>4 artifact(s)"]:::down
    DN11["job_security_tagging<br/>4 artifact(s)"]:::down
    DN_MORE["+2 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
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

  subgraph S_resolve_sources["Step: resolve_sources"]
    T0["resolve_history_source<br/>[DET] W0 · 1w · application"]:::DET
    T1["bind_snapshot<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_acquire["Step: acquire"]
    T2["changelog_history<br/>[DET] W1 · 1w · application"]:::DET
    T3["git_history<br/>[DET] W2 · 1w · application"]:::DET
    T4["normalize_changes<br/>[DET] W3 · 1w · application"]:::DET
    T5["github_enrichment<br/>[DET] W4 · 1w · application"]:::DET
  end
  subgraph S_analyze["Step: analyze"]
    T6["classify_changes<br/>[DET] W5 · 1w · application"]:::DET
    T7["co_change<br/>[DET] W6 · 1w · application"]:::DET
    T8["compute_signals<br/>[DET] W6 · 1w · application"]:::DET
    T9["blame_age<br/>[DET] W7 · 1w · application"]:::DET
    T10["line_history<br/>[DET] W7 · 1w · application"]:::DET
    T11["symbol_spans<br/>[DET] W7 · 1w · application"]:::DET
    T12["fix_on_fix<br/>[DET] W8 · 1w · application"]:::DET
    T13["symbol_signals<br/>[DET] W9 · 1w · application"]:::DET
    T14["rank<br/>[DET] W10 · 1w · application"]:::DET
  end
  subgraph S_publish["Step: publish"]
    T15["index_history<br/>[INDEX] W11 · 1w · application"]:::INDEX
    T16["publish_handoff<br/>[SEAL] W12 · 1w · application"]:::SEAL
  end
  T0 --> T2
  T1 --> T3
  T4 --> T5
  T3 --> T4
  T8 --> T9
  T4 --> T6
  T5 --> T6
  T6 --> T7
  T6 --> T8
  T10 --> T12
  T11 --> T12
  T8 --> T10
  T9 --> T14
  T7 --> T14
  T13 --> T14
  T12 --> T13
  T8 --> T11
  T14 --> T15
  T2 --> T15
  T15 --> T16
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

  PS0["Step: acquire"]:::step
  PS1["Step: analyze"]:::step
  PS2["Step: publish"]:::step
  DS0["history_documents<br/>appsec-review/source-history-analysis/2<br/>(artifact_only)"]:::art
  PS2 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["history_signals<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS1
  MCP2["MCP: find"]:::mcp
  DS1 --> MCP2
  MCP3["MCP: query_precomputed"]:::mcp
  DS1 --> MCP3
  MCP4["MCP: search"]:::mcp
  DS1 --> MCP4
  MCP5["MCP: trace"]:::mcp
  DS1 --> MCP5
  DS2["history_tool_io<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["raw_git_history<br/>application/octet-stream<br/>(protected)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `resolve_sources` (2 tasks)

1. Resolve `REVIEW_INTAKE`, `MODEL_PREFLIGHT`, optional `BINARY_EVIDENCE`, and
   `job_target_catalog` `Artifact`s (`SOURCE_FILES`, `COMPONENTS`, `BUILD_UNITS`,
   `DECLARATION_SYMBOLS`, `TARGET_DOCUMENTS`, `CATALOG_DOCUMENTS`, `TARGET_ARTIFACT_INPUTS`) from
   `jobs/<upstream>/*/current/out/<artifact>/` through the
   [input contract](../../architecture/job-input-contracts.md); require equal source identities. Load
   acquisition identity and catalog component roots. Apply configured exclusions and the Swift
   execution policy without inventing target scope.
2. Discover bounded local/acquired source lanes, retaining source IDs, root mappings, and pinned
   revisions. Each lane owns its files rather than borrowing a neighboring repository's history.
   When repositories are found only below the target root, the inventoried files outside all of them
   become a separate source `.` with the gap `history_paths_unowned`.
3. Resolve local Git metadata. `resolve_git_source` anchors at resolved `HEAD`; only unresolved
   `HEAD` falls back to a known mainline tip, with an observation. Verify acquired revision
   binding; do not silently analyze a newer branch tip.
4. Run the bounded tree listing and compare cataloged SHA-256 file bytes with Git blob IDs.
   Retain exact versus divergent/untracked paths. If no cataloged files match, mark history
   unrelated and empty the eligible set. Changed source bytes raise.
5. Record skipped policy/not-applicable lanes distinctly from discovery or execution gaps.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `resolve_sources.resolve_history_source` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W1 | `resolve_sources.bind_snapshot` | **DET** | `1` / `application` | `resolve_sources.resolve_history_source` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |

### Step 2: `acquire` (4 tasks)

1. For bound Git lanes, request first-parent log and message streams with one extra change to
   detect the configured change bound (`max_changes = 20000`, `git.max_changed_paths = 1000000`,
   `git.max_output_bytes = 268435456`). Enforce tool-output/file-size and parser record/path
   bounds; discard incomplete output rather than normalizing it as complete history.
2. Retain protected raw streams under `RAW_GIT_HISTORY` (`out/raw_git_history/`) and
   `HISTORY_TOOL_IO` (`out/history_tool_io/`) with image, command, and source identities. Verify
   their hashes while parsing. Normalize renames/current paths, shallow history, bulk changes, and
   a calendar window anchored at the selected snapshot commit's committer time, not the current
   date. A commit whose date Git can't read is left out and named in a `commit_date_unreadable` gap; the
   other commits stay.
3. Enrich only eligible repository identities at the configured GitHub endpoint, subject to
   credentials and request/page/record limits. Preserve unavailable/indeterminate review facts.
4. Independently parse cataloged change-log files in shallowest-path order within configured
   AAA-scale file/byte/entry/line/path bounds (`changelog.max_files = 2048`,
   `changelog.max_entries = 100000`). Remove author/message text from normalized output; bind path
   mentions to `CATALOG_DOCUMENTS` identities. Contain ordinary parser failures per file/source,
   but propagate `ChangelogIntegrityError` for changed source bytes.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `acquire.changelog_history` | **DET** | `1` / `application` | `resolve_sources.resolve_history_source` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W2 | `acquire.git_history` | **DET** | `1` / `application` | `resolve_sources.bind_snapshot` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W3 | `acquire.normalize_changes` | **DET** | `1` / `application` | `acquire.git_history` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W4 | `acquire.github_enrichment` | **DET** | `1` / `application` | `acquire.normalize_changes` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |

### Step 3: `analyze` (9 tasks)

1. Classify changes from bounded messages and review labels against `CATALOG_DOCUMENTS` file
   identities. Compute file/component churn, frequency, author, and recency signals; retain SII
   code eligibility for `Dockerfile*`, `.S`/`.s`/`.asm` assembly, and C++ `.ipp`/`.inl`/`.tpp`
   implementation headers while applying ranking exclusions to non-code/tooling files, generated,
   vendored, fixture, documentation, lockfile, bulk, and formatting work as configured.
2. Select highest-churn eligible files up to AAA-scale bounds (`blame_max_files = 250000`,
   `line_history.max_files = 250000`) for blame, co-change, and line-history analysis. Divergent
   files do not acquire exact line attribution.
3. Obtain bounded Tree-sitter spans (`symbols.max_files = 250000`,
   `symbols.max_nodes_per_file = 200000`) only for supported, exact files. Verify grammar/image,
   request scope, file hashes, and returned locations; report missing/truncated parsing.
4. Attribute hunks to innermost symbols and detect fix-on-fix only where line/symbol evidence
   permits it. Preserve undetermined matches and unavailable timing signals.
5. Rank file and symbol populations separately using transformed, min-max-normalized metrics.
   Missing metrics reduce `weight_coverage`, not zero-fill the inputs. Break ties deterministically;
   derive component priority from its best file and retain configured top hotspot counts.
   Shipped configuration uses fixed `hotspot_count`: `proportional_ratio` is unset and defaults
   to `None`. Proportional selection is opt-in; when configured, its population-derived cap
   uses the optional `min_hotspots`/`max_hotspots` bounds.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `analyze.classify_changes` | **DET** | `1` / `application` | `acquire.normalize_changes`, `acquire.github_enrichment` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W6 | `analyze.co_change` | **DET** | `1` / `application` | `analyze.classify_changes` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W6 | `analyze.compute_signals` | **DET** | `1` / `application` | `analyze.classify_changes` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W7 | `analyze.blame_age` | **DET** | `1` / `application` | `analyze.compute_signals` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W7 | `analyze.line_history` | **DET** | `1` / `application` | `analyze.compute_signals` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W7 | `analyze.symbol_spans` | **DET** | `1` / `application` | `analyze.compute_signals` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W8 | `analyze.fix_on_fix` | **DET** | `1` / `application` | `analyze.line_history`, `analyze.symbol_spans` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W9 | `analyze.symbol_signals` | **DET** | `1` / `application` | `analyze.fix_on_fix` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W10 | `analyze.rank` | **DET** | `1` / `application` | `analyze.blame_age`, `analyze.co_change`, `analyze.symbol_signals` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |

### Step 4: `publish` (2 tasks)

1. Write immutable `HISTORY_SIGNALS` SQLite shards (`out/history_signals/<shard_id>-<fingerprint>.sqlite`,
   `appsec-review/retrieval-index/2`) for each source, with changes, signals, hotspots, resolving
   locations, coverage, and separately labeled change-log records.
2. Set change-log role to `primary` only when it ranks files and Git ranking is absent or has
   shallow/truncated/unrelated coverage; otherwise use `supplement`. Never add entry mentions
   to Git commit counts or SII.
3. Recompute the history identity before writing `HISTORY_DOCUMENTS` (`out/history_documents/`,
   `appsec-review/source-history-analysis/2`); reject drift. If some inventoried files belong to no
   source, the document's `decision` is `PARTIAL` instead of `SUCCEEDED` and `coverage` holds the
   unowned and inventoried file counts.
4. Seal `jobs/job_source_history_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), write
   compact `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. Multi-source
   publication keeps per-source populations rather than constructing one misleading
   cross-repository ranking.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W11 | `publish.index_history` | **INDEX** | `1` / `application` | `analyze.rank`, `acquire.changelog_history` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |
| W12 | `publish.publish_handoff` | **SEAL** | `1` / `application` | `publish.index_history` | In-process / undeclared (`T-147`) · [`job.py#L148`](../../../src/appsec_review/jobs/job_source_history_analysis/job.py#L148) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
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
| `history_documents` | `publish` | `appsec-review/source-history-analysis/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `history_signals` | `publish` | `appsec-review/retrieval-index/2` | `indexed` | `history` | `find`, `query_precomputed`, `search`, `trace` |
| `history_tool_io` | `analyze` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `raw_git_history` | `acquire` | `application/octet-stream` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `blame_max_file_bytes` | `1048576` |
| `blame_max_files` | `250000` |
| `bulk_change_file_threshold` | `500` |
| `changelog` | `{6 keys}` |
| `co_change_min_support` | `3` |
| `co_change_top_k` | `10` |
| `filters` | `{7 keys}` |
| `fix_labels` | `bug, fix, regression` |
| `fix_on_fix.interval_days` | `30` |
| `git` | `{5 keys}` |
| `github` | `{9 keys}` |
| `history_window_months` | `6` |
| `hotspot_count` | `10` |
| `line_history.max_file_bytes` | `1048576` |
| `line_history.max_files` | `250000` |
| `max_changes` | `20000` |
| `minor_author_share` | `0.05` |
| `ranking_top_n` | `200` |
| `recency_half_life_days` | `90` |
| `security_labels` | `security, vulnerability` |
| `sii` | `{4 keys}` |
| `symbols.enabled` | `true` |
| `symbols.max_file_bytes` | `1048576` |
| `symbols.max_files` | `250000` |

### Epistemic Gaps & Fail Gates

Git, GitHub, and analysis units stream `appsec-review/producer-gap/1` records to `gaps.jsonl`
(`producer_reported_gap`, `retryable=False` by default). Explicit `GAP` dispositions request retry
for Git tree/log/message failures, Git output limits, retryable GitHub enrichment, line-history
execution, and unavailable/failed Tree-sitter execution. Read `gaps.jsonl` for the resulting retry
flag; do not assign true to every string mentioning a tool. Framework failures abort the attempt
before `current` moves.

| Observing area | Source-derived reasons and interpretation |
| --- | --- |
| Source discovery/binding | `no_commits` and `no_target` are `SKIPPED_NA`; missing Git metadata is the gap `no_git_metadata`. `history_paths_unowned` names inventoried files outside every discovered repository. Disabled Git/Swift is policy. Outside-target metadata, linked worktrees, unsupported object/ref formats, partial clones, unresolved alternates, invalid shallow data, discovery bounds, unsupported acquisition backends, and revision mismatches leave missing/unsupported history. `tree_listing_truncated`, `submodule_history_not_followed`, `history_not_of_snapshot`, `working_tree_divergent`, and `untracked_path` limit binding. |
| Acquisition/normalization/classification | `commit_date_unreadable:<commit>`, `git_execution_failed`, `git_output_limit_reached`, `git_record_bound_reached`, `git_changed_path_bound_reached`, `history_window_truncated`, `shallow_history`, `commit_message_bound_reached`, and `message_stream_misaligned` retain incomplete history or classification. |
| GitHub enrichment | Disabled/unidentified repositories are explicit skips. When Git history itself is a gap, enrichment is `PARTIAL` with `no_git_history`. Missing credentials, unavailable/not-found snapshot, transport/auth/rate-limit failures, request budget, malformed/unavailable pages, unsafe pagination, and page/record bounds leave missing or indeterminate review facts; incomplete review history is not proof of bypass. |
| Blame/line/symbol analysis | `blame_bound_reached`, `blame_execution_failed`, `blame_skipped:no_dated_commit`; line-history file/count/truncation/parse/execution limits; disabled/unsupported/oversize/bounded/truncated symbols; unavailable/failed/omitted Tree-sitter results; `fix_on_fix_undetermined` and `symbol_attribution_incomplete`. Per-hotspot coverage also names unavailable complexity, young-line share, PR timing, and deployment timing. |

`acquire.changelog_history` emits typed `producer-gap/1` records, all with `retryable=False`:

| Canonical code | Change-log payload reasons |
| --- | --- |
| `input_unavailable` | `changelog_excluded_from_inventory`, `changelog_unreadable` |
| `truncated` | `changelog_file_bound_reached`, `changelog_bytes_truncated`, `changelog_entry_bound_reached`, `changelog_entry_paths_truncated`, `changelog_line_too_long`, `changelog_message_truncated` |
| `producer_failed` | `changelog_parser_failed`, `changelog_unit_failed` |
| `parser_error` | `changelog_format_unrecognized`, `changelog_mixed_format`, `changelog_unparsed_lines` |
| `location_unresolved` | `changelog_paths_unbound` |

Deleted-file mentions, unsupported prose formats, and shallow histories may be understandable, but
a walk must explicitly approve their cost; no known limitation is automatically expected.
See [job interchange](../../architecture/job-interchange.md).

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match resolved `jobs/job_review_intake/*/current/out/` and
   `jobs/job_target_catalog/*/current/out/` digests and acquisition revisions to `status.json` and
   `history_documents`. Verify each source-root/file mapping, Git snapshot, and retained
   `RAW_GIT_HISTORY` stream identity.
2. **B. Independent comparison:** Independently count first-parent commits in the same window,
   compare added/deleted lines for selected files, and recompute one ranking from raw metrics.
   Compare exact/divergent/untracked totals with Git blob/source bytes. Separately count
   change-log entries/path mentions and verify sampled symbol locations; never compare their
   entry counts as if they were commits.
3. **C. Gaps:** Group `gaps.jsonl` records by code, reason, and source; reconcile typed change-log
   records with payload counts and inspect hotspot weight coverage. Classify unsupported
   history, tooling failures, and omitted coverage against the walk's expected list; stop on
   unlisted causes, even when another lane produced useful rankings.
4. **D. Baseline:** After comparison, use `stepwise.py accept`; record corpus namespace and saved
   per-source baseline of snapshot/window, eligible counts, ranking populations, and coverage.

### Resume & Invalidation

Target bytes alone exclude VCS metadata, so instance reuse binds `history_identity` and
`_run_history_identity` (bounded source metadata, refs/HEAD, object format, shallow boundaries, and
Git configuration hashes across cataloged component roots) alongside upstream `*/current` targets
and configuration, rechecking that identity before publication. Outputs write to
`jobs/job_source_history_analysis/default/attempt_<NNNN>/out/` and publish by atomically flipping
`current -> attempt_<NNNN>`. Running `--restart-from-job job_source_history_analysis` (or any
upstream producer) topologically unlinks `current` on `job_source_history_analysis` and its
transitive descendants (`job_target_analysis_plan`, `job_review_prioritization`,
`job_security_tagging`, `job_review_data_indexing`, etc.) while keeping historical `attempt_<NNNN>`
directories and upstream `*/current` intact. See
[jobs and runtime](../../architecture/jobs-and-runtime.md), [recovery and repair](../../operations/recovery-repair.md),
[job-local operational tuning](../../operations/job-tuning.md), and
[source-history-analysis](../../operations/source-history-analysis.md#tuning-and-whole-job-recovery-job_source_history_analysis).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_source_history_analysis/test_analysis.py`<br>`tests/integration/job_source_history_analysis/test_changelog_projection.py`<br>`tests/integration/job_source_history_analysis/test_components.py`<br>`tests/integration/job_source_history_analysis/test_hotspots.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_source_history_analysis/test_algorithms.py`<br>`tests/unit/job_source_history_analysis/test_artifacts.py`<br>`tests/unit/job_source_history_analysis/test_changelog.py`<br>`tests/unit/job_source_history_analysis/test_contract.py`<br>`tests/unit/job_source_history_analysis/test_edge_cases.py`<br>`tests/unit/job_source_history_analysis/test_fingerprint.py`<br>`tests/unit/job_source_history_analysis/test_git.py`<br>`tests/unit/job_source_history_analysis/test_github.py`<br>`tests/unit/job_source_history_analysis/test_handlers.py`<br>`tests/unit/job_source_history_analysis/test_legacy_hotspots.py`<br>`tests/unit/job_source_history_analysis/test_publication.py`<br>`tests/unit/job_source_history_analysis/test_proportional_hotspots.py`<br>`tests/unit/job_source_history_analysis/test_settings.py`<br>`tests/unit/job_source_history_analysis/test_sources.py`<br>`tests/unit/job_source_history_analysis/test_symbols_handler.py` |
