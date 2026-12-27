---
title: "job_post_build_security_assessment — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_post_build_security_assessment"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_post_build_security_assessment — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_post_build_security_assessment.md`](../../operations/job_post_build_security_assessment.md) | **PDF Edition:** [`job_post_build_security_assessment.pdf`](../pdf/job_post_build_security_assessment.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_post_build_security_assessment` (`post_build_security_assessment`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `scanners and evidence collection` |
| **Execution Mode** | LLM + Index + Deterministic |
| **Steps / Tasks** | 7 steps / 7 tasks (max workers: `8`) |
| **Accepted Inputs** | 28 artifacts (17 required, 11 optional) from 6 upstream producer(s) |
| **Published Datasets** | 2 datasets (1 indexed, 1 artifact-only) |
| **Downstream Consumers** | 14 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `build_security` / `coverage`, `query_build_security`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-haiku-5-5` · Specialized workers: 1 |
| **Dagster Predecessors** | `job_cpp_compiled_analysis` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Relate accepted build commands and produced binary metadata to deterministic hardening checks,
then optionally ask a bounded model to explain evidence-backed concerns. This answers which
protections were requested or observed for a particular build family and artifact, not whether a
binary is exploitable or the source is secure. Unknown, unsupported and family-inapplicable checks
are not passes; model validation labels remain observations rather than final security findings.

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
    UP2["job_cpp_compiled_analysis<br/>8 artifacts (2 req / 6 opt)<br/>cpp_build_graph, clang_ast +6"]:::up
    UP3["job_project_build<br/>4 artifacts (2 req / 2 opt)<br/>topology_refinement_inputs, project_build_dispatch +2"]:::up
    UP4["job_target_analysis_plan<br/>3 artifacts (2 req / 1 opt)<br/>planning_feedback_cache, analysis_plan +1"]:::up
    UP5["job_build_environment_analysis<br/>1 artifacts (1 req / 0 opt)<br/>build_environment"]:::up
  end

  subgraph JOB["job_post_build_security_assessment (7 steps · 7 tasks)"]
    ENGINE["job_post_build_security_assessment<br/>Mode: LLM + Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-haiku-5-5<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>2 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN2["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN3["job_independent_review_club<br/>2 artifact(s)"]:::down
    DN4["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN5["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN6["job_openvex_export<br/>1 artifact(s)"]:::down
    DN7["job_owasp_control_assessment<br/>1 artifact(s)"]:::down
    DN8["job_poc_generation<br/>2 artifact(s)"]:::down
    DN9["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN10["job_review_data_indexing<br/>2 artifact(s)"]:::down
    DN11["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN_MORE["+2 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  UP4 --> ENGINE
  UP5 --> ENGINE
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
    T0["accepted_cpp_build<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_provenance["Step: provenance"]
    T1["native_units<br/>[DET] W1 · 1w · cpp_analysis"]:::DET
  end
  subgraph S_inspection["Step: inspection"]
    T2["native_units<br/>[DET] W2 · 1w · cpp_analysis"]:::DET
  end
  subgraph S_deterministic["Step: deterministic"]
    T3["native_units<br/>[DET] W3 · 1w · cpp_analysis"]:::DET
  end
  subgraph S_inference["Step: inference"]
    T4["native_units<br/>[LLM] W4 · 1w · cpp_analysis"]:::LLM
  end
  subgraph S_index["Step: index"]
    T5["native_units<br/>[INDEX] W5 · 1w · application"]:::INDEX
  end
  subgraph S_publication["Step: publication"]
    T6["publish_handoff<br/>[SEAL] W6 · 1w · application"]:::SEAL
  end
  T1 --> T3
  T2 --> T3
  T0 --> T5
  T1 --> T5
  T2 --> T5
  T3 --> T5
  T4 --> T5
  T1 --> T4
  T2 --> T4
  T3 --> T4
  T1 --> T2
  T0 --> T1
  T5 --> T6
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: index"]:::step
  PS1["Step: publication"]:::step
  DS0["build_security<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS0
  MCP0["MCP: query_build_security"]:::mcp
  DS0 --> MCP0
  DS1["build_security_documents<br/>appsec-review/post-build-security-assessment/1<br/>(artifact_only)"]:::art
  PS1 --> DS1
  MCP1["MCP: coverage"]:::mcp
  DS1 --> MCP1
  MCP2["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP2
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve declared `Job.consumes` `Artifact`s from `job_cpp_compiled_analysis`,
   `job_project_build`, `job_build_environment_analysis`, `job_target_analysis_plan`, and
   `job_target_catalog` via `ctx.inputs(...)`, `ctx.read_json_inputs(...)`, and
   `ctx.sqlite_inputs(...)` (`mode=ro&immutable=1`) under `jobs/<upstream>/*/current/out/<artifact>/`;
   require the current target snapshot and retain successful catalogs and unavailable cases
   separately.
2. When `job_language_build` outputs (`LANGUAGE_BUILD_RECEIPTS`, `BUILD_WORKSPACES` zero-copy
   `kind="dir"` clumps, and family documents) exist under
   `jobs/job_language_build/*/current/out/`, add successful non-native family cases with native
   binary artifacts or wheel members, excluding native-component cases already covered by the
   C/C++ lane. Exclude managed PE assemblies from native AOT expectations. A native unit that was
   built successfully in a Windows container is also a case. It is judged on its produced binaries
   only and replaces the unfinished C/C++-lane case of the same unit. If it has no binary, the gap is
   `<unit>: the Windows build succeeded but no binary was available to inspect`.
3. Missing `job_language_build` outputs are recorded as a named load gap; that means non-native
   family coverage was not inspected, not that no such binary exists.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_cpp_build` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1176`](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1176) |

### Step 2: `provenance` (1 task)

1. Process sorted cases independently. Not-applicable and blocked cases still write hash-bound
   empty provenance documents so later stages can bind absence without inventing evidence.
2. For native cases, prefer accepted protected compile commands; otherwise read retained compile
   and link rows. Preserve missing exact argv, linker/archiver capture, per-action environment,
   execution receipt and timing/exit facts as reasons.
3. Keep protected raw commands separate from sanitized searchable argv. Normalize action/toolchain
   facts and declared/discovered inputs; distinguish action-level timing from whole-build fallback.
4. Verify cataloged artifact bytes, then inspect supported candidates directly in the sealed
   upstream `BUILD_WORKSPACES` / `PROBE_WORKSPACES` directory clumps within the local size policy.
   Keep rejected catalog paths excluded from discovery. Resolve outputs and inputs against captured
   cwd and the workspace-to-case mapping; require a unique full-path producer. Never join by
   basename/suffix or guess cwd from `link.txt`. Retain missing/ambiguous attribution; only
   resolved paths produce exact indexed relations.
5. For family cases, verify receipt artifacts and extract only bounded selected binary members
   of wheels into attempt-owned paths, retaining archive/member identity. No captured native actions
   means family hardening expectations, not fabricated C flags.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `provenance.native_units` | **DET** | `1` / `cpp_analysis` | `load.accepted_cpp_build` | In-process / undeclared (`T-147`) · [`job.py#L1221`](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1221) |

### Step 3: `inspection` (1 task)

1. Inspect retained artifacts using bounded ELF, PE/COFF, Mach-O, archive and other format readers.
   Preserve unsupported or malformed formats and missing semantic decoding. Recheck the inspected
   hash against provenance. Oversized artifacts publish uniform unsupported records, not an index
   exception. Recognize Mach-O magic before COFF suffix fallback. Incomplete ELF tables name the
   omission and leave unavailable protection/symbol/debug absence unknown.
2. Join bounded retained native nm/readelf records by binary hash where available; do not invoke
   those tools again here. Missing pinned ELF observation remains a gap.
3. Publish `binary-inspections.json` with inspected counts, raw binary hashes, parser identity,
   extracted facts and reasons, and run [`peelf_dissection.py`](../../../src/appsec_review/jobs/job_post_build_security_assessment/peelf_dissection.py)
   (`tool-exe-viewer` `peelf_viewer` v1.1.0 in `--headless` mode under `--network none`) over
   first-party binaries to capture `--clr`, `--rtti`, `--trace-to` (`peelf_trace/1`), and
   `--dissect` (`peelf_dissection/1` stack frame bytes, stack canaries, local buffer frame offsets,
   and CFG guard summaries). At most 8 binaries are dissected per case, those with symbol files
   beside them first; dissection stops after 8 failures and names the gap. A retained file is not
   proof every binary property was decoded.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `inspection.native_units` | **DET** | `1` / `cpp_analysis` | `provenance.native_units` | In-process / undeclared (`T-147`) · [`job.py#L1221`](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1221) |

### Step 4: `deterministic` (1 task)

1. Evaluate supported compiler/flag and binary-format rules with action/artifact evidence IDs.
   Flag-driven native/mixed cases differ from no-compile-action family cases. Supported aliases and
   direct compiler wrappers retain classification; unresolved tool identities remain gaps.
   Evaluate options in order, including disabling overrides and macro undefines; unexpanded
   response files (including linker-forwarded `-Wl,@file` and `-Xlinker @file`) leave posture
   unknown and retain a provenance gap. Unknown ELF classification cannot establish that linked
   protections are inapplicable: PIE/RELRO/NOW stay unknown until applicability can be resolved.
   Link mismatches require a unique producing linker/driver
   for that artifact, and linked-output/architecture applicability (high-entropy VA is PE32+ only).
2. Use documented family expectations where applicable. Required protections are tested against
   observed facts; not-offered or undocumented family defaults yield not-applicable with rationale,
   not a pass. Missing applicable facts yield unknown.
3. Publish `deterministic-results.json` with pass/fail/unknown/not-applicable counts and rule version.
   Applicable unknown checks add a reason; a failing check is a judgment, not a tooling gap by itself.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `deterministic.native_units` | **DET** | `1` / `cpp_analysis` | `provenance.native_units`, `inspection.native_units` | In-process / undeclared (`T-147`) · [`job.py#L1221`](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1221) |

### Step 5: `inference` (1 task)

1. Assemble registered guidance and compact the structured request via `_compact_inference_request`
   and Python-local `WireCodec` (`A*` = `build_action_id`, `CU*` = `compile_unit_id`,
   `B*` = `artifact_id`, `S*` = `sha256`, reconstituted before validation) over normalized actions,
   inspected/dissected artifacts, deterministic checks and admitted evidence IDs, recording raw
   versus submitted topology counts and routing structured compaction omissions into unit/case gaps
   while keeping target/raw command text outside the worker's authority.
2. For a not-applicable case, publish zero-call results. For no actions/artifacts, an over-budget
   request, disabled model or absent injected client, publish zero-call results with reasons.
3. Otherwise run bounded inference/retries. Supply and enforce the closed response shape with
   explicit `schema` and `observations`, no unknown/error fields, and non-coerced claim types.
   Require the selected deterministic check's complete resolving evidence set; resolve supplied
   compile-unit/artifact aliases only for their own subject and retain the resolved scope.
   Reject unusable observations. Malformed proposals exhaust bounded retries to a named gap.
4. Label accepted observations confirmed for a failing related check, refuted for a passing check,
   otherwise unvalidated. This is the validator's deterministic-check comparison, not independent
   proof of every sentence in the model's claim. Publish request/guidance/model identities,
   call counts, rejections and `inference-results.json`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `inference.native_units` | **LLM** | `1` / `cpp_analysis` | `provenance.native_units`, `inspection.native_units`, `deterministic.native_units` | In-process / undeclared (`T-147`) · [`job.py#L1221`](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1221) |

### Step 6: `index` (1 task)

1. Verify all four stage documents against their references and in-memory results. Bind their
   content hashes, protected commands, binary hashes, tool identities, rule/parser/normalizer,
   family selection, model settings/guidance and target/upstream identities into the shard fingerprint.
2. Write `BUILD_SECURITY` (`appsec-review/retrieval-index/2`) SQLite shards into
   `jobs/job_post_build_security_assessment/<instance>/attempt_<NNNN>/out/build_security/` with
   actions, compile units, artifacts, archive members, loader dependencies, first-party
   `peelf_dissection/1` `BINARY_FUNCTION` (`asr:binary_function:<sha256>`) entities, deterministic
   checks and validated model observations.
3. Add source/compile/link/dependency and observed-at relationships only where this producer resolves
   endpoints. Preserve per-case coverage reasons. Loader dependency names are not verified resolved
   package versions, and model observation counts are not finding counts.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `index.native_units` | **INDEX** | `1` / `application` | `load.accepted_cpp_build`, `provenance.native_units`, `inspection.native_units`, `deterministic.native_units`, `inference.native_units` | In-process / undeclared (`T-147`) · [`job.py#L1221`](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1221) |

### Step 7: `publication` (1 task)

1. Write `index-manifest.json` and `post-build-security-summary.json` into
   `out/build_security_documents/` with case/shard counts and rule/parser/normalizer identities.
2. Stream unit and case `appsec-review/producer-gap/1` records (including load-only family gaps and
   structured compaction/inspection reasons) to `gaps.jsonl`, seal `attempt_<NNNN>` read-only
   (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`), and atomically
   flip `jobs/job_post_build_security_assessment/<instance>/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `publication.publish_handoff` | **SEAL** | `1` / `application` | `index.native_units` | In-process / undeclared (`T-147`) · [`job.py#L2441`](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L2441) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | `required` | `reject` |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_project_build` | `image_build_streams` | `text/plain` | `optional` | `gap` |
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
| `build_security` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `build_security` | `query_build_security` |
| `build_security_documents` | `publication` | `appsec-review/post-build-security-assessment/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `bounds` | `{12 keys}` |
| `model` | `{8 keys}` |

### Model Usage & Guidance

The [build security assessor role](../../generated/guidance.md#roles-build_security_assessor) interprets
the supplied deterministic checks and build evidence; the
[build supply-chain persona](../../generated/guidance.md#personas-build_supply_chain) focuses that
interpretation on provenance, build flags and delivered binary properties. Neither can change a
check's deterministic result or authorize new builds, scans or source reads. Disabled/unavailable
inference leaves deterministic assessment intact but incomplete inferential coverage explicit.

The real request and evidence validator are in the
[inference handler](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1793)
and [validation helper](../../../src/appsec_review/jobs/job_post_build_security_assessment/assessment.py#L1687).
Hash-pinned assembly follows [worker contracts](../../architecture/worker-prompt-contracts.md#publication-and-compatibility)
and [guidance selection](../../architecture/guidance-procedures.md#selection-and-provenance);
budgets, models and retries stay in central configuration.

### Epistemic Gaps & Fail Gates

Producer text reasons are streamed to `gaps.jsonl` as `appsec-review/producer-gap/1` records
(`producer_reported_gap`, default non-retryable metadata under
[job interchange](../../architecture/job-interchange.md); non-retryable is not advisory).

- Input absent/failed: unavailable compiled catalog, missing `job_language_build` outputs, missing
  compile/link/action execution provenance, no parseable argv, absent per-action environment or
  timing/exit data, missing/changed cataloged artifacts and unresolved producing actions.
- Present but unsupported: unsupported format, LLVM bitcode semantic decoding, link-map dialect,
  COFF symbol/directive semantics, detailed Mach-O decoding, PE load-configuration protection
  details and empty/unsupported archive member table.
- Coverage missing: wheel member/count/byte limits, binary inspection bounds, unresolved ELF
  dynamic strings, unavailable/truncated PE directories, missing/invalid retained nm/readelf output,
  applicable unknown deterministic checks and bounded model input.
- Tooling/model failure: archive read or malformed binary parsing, failed binary dissection,
  disabled/unavailable inference,
  no build evidence to assess, exhausted model retries and rejected observations.

The [provenance code](../../../src/appsec_review/jobs/job_post_build_security_assessment/job.py)
records some changed artifact identities as reasons and omits those artifacts rather than raising.
By contrast, upstream `Artifact` schema/integrity mismatches and invalid required internal stage
files raise before `current` is updated. No gap is automatically expected for a particular walk.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/job_cpp_compiled_analysis/*/current/out/` and
   `jobs/job_language_build/*/current/out/` `Artifact` digests, catalog/source/binary hashes,
   protected-command references and wheel-member provenance. Confirm managed PE and native-component
   routing, and account for load-only family coverage loss.
2. **B. Independent comparison:** Independently inspect sanitized flags against protected argv
   without copying secrets; compare binary header/protection facts to retained tool-native output
   or a separate format inspection. Recalculate deterministic status counts by family and verify
   model evidence IDs, related check and validation label. Count unresolved artifact/action links.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records across all stages, not
   just `post-build-security-summary.json`. Reconcile parser/tool/model limitations and unknown
   checks with exact inputs and the walk's approved expected list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with action/binary/check identities, family decisions, model provenance and coverage under
   `jobs/job_post_build_security_assessment/*/current/out/`. No live binary/model acceptance is
   asserted here.

### Resume & Invalidation

Each instance runs as an atomic whole-job attempt inside a fresh
`jobs/job_post_build_security_assessment/<instance>/attempt_<NNNN>/` directory without salvaging
per-case unit receipts from prior attempts. Content-addressed shard fingerprints
([assessment.py](../../../src/appsec_review/jobs/job_post_build_security_assessment/assessment.py))
bind protected commands, binary contents, tool identities, parser/normalizer/rule versions, model
and guidance identities, verified provenance/inspection/deterministic/inference documents, family
selection, complete model settings and target snapshot before sealing `attempt_<NNNN>` read-only
(`chmod a-w`) and atomically flipping `current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_post_build_security_assessment` or an upstream build/analysis
producer invokes `prepare_topological_restart`, unlinking `current` on
`job_post_build_security_assessment` and transitive descendants while preserving historical
`attempt_<NNNN>` directories for forensics and keeping valid upstream `*/current` symlinks intact.
Generated task/dataset binding and applicability limitations remain [T-147](../../TODO.md) and
[T-157](../../TODO.md). See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [retrieval](../../architecture/python-and-retrieval.md),
[image pins](../../operations/image-pin-verification.md), [signing](../../operations/signing.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[post-build-security-assessment](../../operations/post-build-security-assessment.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_post_build_security_assessment/test_post_build_jobrunner.py` |
| `live` | `tests/live/test_post_build_security_live.py` |
| `unit` | `tests/unit/job_post_build_security_assessment/test_audit_semantics.py`<br>`tests/unit/job_post_build_security_assessment/test_contract.py`<br>`tests/unit/job_post_build_security_assessment/test_hardening.py`<br>`tests/unit/job_post_build_security_assessment/test_assessment.py`<br>`tests/unit/job_post_build_security_assessment/test_binary_inspection.py`<br>`tests/unit/job_post_build_security_assessment/test_handlers.py`<br>`tests/test_family_binary_assessment.py`<br>`tests/orchestration/dagster/test_post_build_security.py`<br>`tests/unit/job_post_build_security_assessment/test_compaction_and_gaps.py` |
