---
title: "job_target_analysis_plan — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_target_analysis_plan"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_target_analysis_plan — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_target_analysis_plan.md`](../../operations/job_target_analysis_plan.md) | **PDF Edition:** [`job_target_analysis_plan.pdf`](../pdf/job_target_analysis_plan.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_target_analysis_plan` (`target_analysis_plan`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `target acquisition and build` |
| **Execution Mode** | LLM + Index + Deterministic |
| **Steps / Tasks** | 3 steps / 7 tasks (max workers: `1`) |
| **Accepted Inputs** | 12 artifacts (11 required, 1 optional) from 4 upstream producer(s) |
| **Published Datasets** | 3 datasets (1 indexed, 2 artifact-only) |
| **Downstream Consumers** | 19 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `analysis` / `coverage`, `find`, `query_dataset_inventory`, `search`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-haiku-5-5` · Specialized workers: 1 |
| **Dagster Predecessors** | `job_build_environment_analysis`, `job_source_history_analysis` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Which accepted source scopes need which scanners and build recipes, and which build
relationships can deterministic evidence establish? The planner publishes validated scope,
recipe and topology decisions for later admission. It refuses to let model suggestions suppress
mandatory baseline coverage, invent source ownership/dependencies, authorize execution or
turn advisory environment/history context into native target proof.
The [Windows native lane](../../operations/windows-msvc-build.md) treats a standalone Visual C++ build point as
a deterministic admission decision. No generated command or solution filename can select a
Windows daemon, authorize a custom MSBuild task, or replace the frozen operator profile.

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
    UP2["job_build_environment_analysis<br/>1 artifacts (1 req / 0 opt)<br/>build_environment"]:::up
    UP3["job_source_history_analysis<br/>1 artifacts (1 req / 0 opt)<br/>history_documents"]:::up
  end

  subgraph JOB["job_target_analysis_plan (3 steps · 7 tasks)"]
    ENGINE["job_target_analysis_plan<br/>Mode: LLM + Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-haiku-5-5<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>3 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_build_iteration<br/>3 artifact(s)"]:::down
    DN1["job_codeql_analysis<br/>3 artifact(s)"]:::down
    DN2["job_cpp_compiled_analysis<br/>3 artifact(s)"]:::down
    DN3["job_document_issue_analysis<br/>3 artifact(s)"]:::down
    DN4["job_dossier_publication<br/>3 artifact(s)"]:::down
    DN5["job_evidence_collection<br/>2 artifact(s)"]:::down
    DN6["job_independent_review_club<br/>2 artifact(s)"]:::down
    DN7["job_inference_security_review<br/>3 artifact(s)"]:::down
    DN8["job_language_build<br/>3 artifact(s)"]:::down
    DN9["job_lean_finding_verification<br/>3 artifact(s)"]:::down
    DN10["job_owasp_control_assessment<br/>1 artifact(s)"]:::down
    DN11["job_poc_generation<br/>3 artifact(s)"]:::down
    DN_MORE["+7 more downstream jobs"]:::down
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

  subgraph S_catalog_summary["Step: catalog_summary"]
    T0["load_accepted_catalog<br/>[DET] W0 · 1w · application"]:::DET
    T1["summarize_components<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_analysis_decisions["Step: analysis_decisions"]
    T2["apply_deterministic_rules<br/>[DET] W2 · 1w · application"]:::DET
    T3["resolve_ambiguity<br/>[DET] W3 · 1w · application"]:::DET
  end
  subgraph S_plan_acceptance["Step: plan_acceptance"]
    T4["validate_plan<br/>[DET] W4 · 1w · application"]:::DET
    T5["index_plan<br/>[INDEX] W5 · 1w · application"]:::INDEX
    T6["publish_handoff<br/>[SEAL] W6 · 1w · application"]:::SEAL
  end
  T0 --> T2
  T1 --> T2
  T2 --> T3
  T0 --> T3
  T1 --> T3
  T0 --> T1
  T4 --> T5
  T4 --> T6
  T5 --> T6
  T3 --> T6
  T3 --> T4
  T0 --> T4
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: analysis_decisions"]:::step
  PS1["Step: plan_acceptance"]:::step
  DS0["analysis_plan<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS0
  MCP0["MCP: find"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: search"]:::mcp
  DS0 --> MCP1
  MCP2["MCP: trace"]:::mcp
  DS0 --> MCP2
  DS1["analysis_plan_documents<br/>appsec-review/target-analysis-plan/1<br/>(artifact_only)"]:::art
  PS1 --> DS1
  MCP3["MCP: coverage"]:::mcp
  DS1 --> MCP3
  MCP4["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP4
  DS2["planning_feedback_cache<br/>appsec-review/target-analysis-proposal/3<br/>(protected)"]:::art
  PS0 --> DS2
  DS2 --> MCP3
  DS2 --> MCP4
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `catalog_summary` (2 tasks)

1. Resolve `CATALOG_DOCUMENTS`, `SOURCE_FILES`, `DECLARATION_SYMBOLS`, `COMPONENTS`,
   `TARGET_DOCUMENTS`, `BUILD_UNITS`, and `TARGET_ARTIFACT_INPUTS` from
   `jobs/job_target_catalog/*/current/out/` alongside `REVIEW_INTAKE` / `MODEL_PREFLIGHT`, and
   hash-verify child documents and schemas. Require the catalog snapshot to equal the job
   fingerprint, not just a plausible target path. The early descriptor helper's type filter at
   depth three and deeper is not full-schema certification; downstream descriptor and proposal
   validation still decide admission.
2. Read `HISTORY_DOCUMENTS` from `jobs/job_source_history_analysis/*/current/out/` as routing
   context; explicitly mark another snapshot stale. Load `BUILD_ENVIRONMENT` from
   `jobs/job_build_environment_analysis/*/current/out/`; missing expected-current evidence blocks
   instead of silently becoming optional.
3. Apply Swift execution policy to planning inputs. Summarize components, files, descriptors,
   build units, and compile databases under configured AAA-scale item/byte/prefix bounds
   (`summary_max_items = 10000`, `summary_max_bytes = 4194304`, `summary_sample_per_prefix = 100`).
4. Write `catalog-summary.json` under `ANALYSIS_PLAN_DOCUMENTS` (`out/analysis_plan_documents/`)
   and record a truncation reason if the summary was bounded. The summary is model context, not a
   replacement for full catalog descriptor authority. To meet the byte limit, trim build-unit detail
   first (embedded unit copies, the largest descriptor documents, build-point lists), then
   illustrative records. The item limit trims illustrative records. Never drop required build-unit
   identities to fit.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `catalog_summary.load_accepted_catalog` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L321`](../../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L321) |
| W1 | `catalog_summary.summarize_components` | **DET** | `1` / `application` | `catalog_summary.load_accepted_catalog` | In-process / undeclared (`T-147`) · [`job.py#L336`](../../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L336) |

### Step 2: `analysis_decisions` (2 tasks)

1. Derive scanner scopes and mandatory non-selections deterministically from exact cataloged
   paths/hashes (`proposal_bounds.max_scope_files = 500000`). Account for each build unit once,
   initially without a recipe, and retain source-only scopes, compile-database availability, and
   history priority.
2. Compile `build_topology.executable_graph`, its evidence bundle, and planning refinement from
   cataloged declarations. Keep actions `executable=False`; the graph describes relationships,
   not a launch permit.
3. If there are no ambiguities, keep the deterministic plan. If the configured model is
   disabled or unwired, publish a named model-assistance gap without dropping baseline scanners.
4. Otherwise partition non-Unity units by family, build system, and required image profile;
   enforce AAA-scale scope/unit bounds (`feedback.max_scopes = 20000`,
   `feedback.units_per_scope = 2048`) and recursively bisect oversized multi-unit requests. An
   oversized singleton first sheds detail from the model's copy; if it still does not fit it gets a
   bounded-feedback gap, not a larger allowance.
5. Assemble hash-pinned guidance and closed allowlists. Run `bounded_feedback` with one shared
   per-scope call/deadline/byte budget for initial responses, repairs, and evidence rounds.
   `need_evidence` may request only allowed inventory paths and exact raw hashes: selected
   unit roots plus their exact cataloged descriptors, including a descriptor outside its unit
   root. Descriptors trimmed from the summary can be offered again; unrelated siblings cannot.
   Verify bytes, withhold sensitive content, and reject nonprogressing or unsupported requests.
6. Validate `final` recipes or explicit abstentions against cataloged units and image/command
   policy (`proposal_bounds.max_proposals = 4096`). Merge validated recipes, record contradictions
   and omissions, and recompile the whole graph; a model hint cannot become scheduling or compiler
   authority. Nested response types are checked before descriptor normalization; malformed shapes
   consume bounded repair opportunities rather than escaping as incidental Python type errors.
7. Persist validated proposals to `PLANNING_FEEDBACK_CACHE` (`out/planning_feedback_cache/`,
   `appsec-review/target-analysis-proposal/3`) only when complete without abstentions. Recognized
   response/provider/timeout failures consume the finite budget and yield named exhaustion. A group
   whose model call fails outright yields `planning_group_failed`, and other groups' accepted recipes
   are kept. A Copilot routing error, an active cancellation and unexpected application/integrity
   errors propagate.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `analysis_decisions.apply_deterministic_rules` | **DET** | `1` / `application` | `catalog_summary.load_accepted_catalog`, `catalog_summary.summarize_components` | In-process / undeclared (`T-147`) · [`job.py#L352`](../../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L352) |
| W3 | `analysis_decisions.resolve_ambiguity` | **DET** | `1` / `application` | `analysis_decisions.apply_deterministic_rules`, `catalog_summary.load_accepted_catalog`, `catalog_summary.summarize_components` | In-process / undeclared (`T-147`) · [`job.py#L380`](../../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L380) |

### Step 3: `plan_acceptance` (3 tasks)

1. Validate source identity, exact scanner scopes, mandatory baseline accounting, cataloged
   components/history paths, one action per build unit, and unmodified descriptor facts.
2. Validate every recipe, reject inferred Unity recipes, and reproduce the graph from the
   whole cataloged declaration set. Reject foreign identities or a different graph.
3. Write `accepted-analysis-plan.json` under `ANALYSIS_PLAN_DOCUMENTS`
   (`out/analysis_plan_documents/`, `appsec-review/target-analysis-plan/1`) and index components,
   selections, build actions, and source-backed topology facts in `ANALYSIS_PLAN`
   (`out/analysis_plan/*.sqlite`, `appsec-review/retrieval-index/2`).
4. Seal `jobs/job_target_analysis_plan/default/attempt_<NNNN>/` read-only (`chmod a-w`), write
   compact `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `plan_acceptance.validate_plan` | **DET** | `1` / `application` | `analysis_decisions.resolve_ambiguity`, `catalog_summary.load_accepted_catalog` | In-process / undeclared (`T-147`) · [`job.py#L624`](../../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L624) |
| W5 | `plan_acceptance.index_plan` | **INDEX** | `1` / `application` | `plan_acceptance.validate_plan` | In-process / undeclared (`T-147`) · [`job.py#L638`](../../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L638) |
| W6 | `plan_acceptance.publish_handoff` | **SEAL** | `1` / `application` | `plan_acceptance.validate_plan`, `plan_acceptance.index_plan`, `analysis_decisions.resolve_ambiguity` | In-process / undeclared (`T-147`) · [`job.py#L801`](../../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L801) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | `required` | `reject` |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | `required` | `reject` |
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
| `analysis_plan` | `plan_acceptance` | `appsec-review/retrieval-index/2` | `indexed` | `analysis` | `find`, `search`, `trace` |
| `analysis_plan_documents` | `plan_acceptance` | `appsec-review/target-analysis-plan/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `planning_feedback_cache` | `analysis_decisions` | `appsec-review/target-analysis-proposal/3` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `feedback` | `{11 keys}` |
| `model` | `{9 keys}` |
| `proposal_bounds` | `{5 keys}` |
| `summary_max_bytes` | `4194304` |
| `summary_max_items` | `10000` |
| `summary_sample_per_prefix` | `100` |

### Model Usage & Guidance

`build_planning` selects the [DevOps persona](../../generated/guidance.md#personas-devops_engineer)
with the family-specific Build Engineer role because the bounded question is how to prepare
that family's accepted build unit, not whether the application is vulnerable. Roles cover
[native](../../generated/guidance.md#roles-build_engineer_native),
[Rust](../../generated/guidance.md#roles-build_engineer_rust),
[Go](../../generated/guidance.md#roles-build_engineer_go),
[Java](../../generated/guidance.md#roles-build_engineer_java),
[Node](../../generated/guidance.md#roles-build_engineer_node),
[.NET](../../generated/guidance.md#roles-build_engineer_dotnet),
[Python](../../generated/guidance.md#roles-build_engineer_python),
[PHP](../../generated/guidance.md#roles-build_engineer_php) and
[Wasm](../../generated/guidance.md#roles-build_engineer_wasm).
The [registered planning procedure](../../generated/guidance.md#runtime_skills-target-analysis-planning)
is selected through the governed worker boundary; Unity is excluded from generic inference.
Request allowlists grant no scanner/component choices in this path. See
[worker prompt contracts](../../architecture/worker-prompt-contracts.md) for assembly and authority;
generated declarations above identify model settings without proving a call occurred.

### Epistemic Gaps & Fail Gates

Unit gap strings are streamed as `appsec-review/producer-gap/1` records to `gaps.jsonl`
(`producer_reported_gap`, `retryable=False`); false is not an advisory waiver.

| Where | Causes retained in the plan or unit |
| --- | --- |
| Summary/deterministic rules | Summary truncation, inherited catalog omissions, disabled Swift, unavailable/stale history context, partial history coverage (`source history: …`), missing recognized build systems or compile databases, and the distinction between descriptor targets and compiled link outputs. |
| Environment/topology compilation | Partial/unavailable environment context; compiler-produced graph reasons for unsupported/unresolved ownership/products, cycles, dynamic declarations, and incomplete dependency discovery. |
| Ambiguity resolution | Disabled/unavailable model, omitted bounded scopes, explicit model abstentions, bounded-feedback exhaustion, and a group whose model call failed (`planning_group_failed`). |
| `bounded_feedback` | Internal deadline, request/response byte bounds, a prompt still too long after three reductions (`model_token_cap`), call/evidence-round exhaustion, timeout/provider/output/schema errors, sensitive output rejection, invalid/out-of-scope/hash-mismatched evidence requests, repeated requests, document/additive byte bounds, unsupported encoding, and sensitive evidence withheld. |

Malformed cache data, changed upstream evidence, escaped paths, invalid mandatory coverage, or a
graph that fails reproduction raises before `current` moves instead of becoming a safe fallback.
Unexpected errors other than a failed group call, and external cancellation, are not a successful bounded
exhaustion. A walk must establish every cause against source and its approved expected-gaps list;
deterministic unknowns still have a review cost. See
[job interchange](../../architecture/job-interchange.md).

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match resolved `jobs/<upstream>/*/current/out/<artifact>/` catalog, history, and
   environment digests to `status.json` and `accepted-analysis-plan.json`. Verify summary
   provenance, environment mode/reference, and every additional evidence hash.
2. **B. Independent comparison:** Compare the plan's build-unit IDs/count against catalog
   descriptors, scanner scopes against independent applicability checks, and graph edges against
   source declaration lines. Reproduce the deterministic graph from its evidence bundle; inspect
   selected recipe cwd/inputs/outputs without executing them.
3. **C. Gaps:** Group `gaps.jsonl` records and inspect topology/feedback reasons, omitted scopes,
   null recipes, and abstentions. A model-disabled run is not complete recipe coverage. Stop for
   any cause not authorized by the walk.
4. **D. Baseline:** After those checks, use `stepwise.py accept`; record corpus namespace and
   saved baseline of scoped units, selections, graph identity, recipe dispositions, and gaps.

### Resume & Invalidation

Instances write to `jobs/job_target_analysis_plan/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `*/current` targets, environment availability, and configuration match; failed or
invalidated reruns execute in a fresh `attempt_<NNNN>` directory without salvaging partial
`bounded_feedback` conversations across attempts. Running
`--restart-from-job job_target_analysis_plan` (or any upstream producer) topologically unlinks
`current` on `job_target_analysis_plan` and its transitive descendants (`job_project_build`,
`job_language_build`, `job_codeql_analysis`, `job_security_tagging`, etc.) while keeping historical
`attempt_<NNNN>` directories and upstream `*/current` intact. Within an attempt, `ANALYSIS_PLAN`
SQLite shard fingerprints bind `accepted-analysis-plan.json` plus parser/normalizer/mapping
identities. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md), and
[target-analysis-planning](../../operations/target-analysis-planning.md#tuning-and-whole-job-recovery-job_target_analysis_plan).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_target_analysis_plan/test_target_analysis_plan_graph.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_build_environment_analysis/test_catalog_inputs.py`<br>`tests/unit/job_target_analysis_plan/test_contract.py`<br>`tests/unit/job_target_analysis_plan/test_partitioning.py`<br>`tests/unit/job_target_analysis_plan/test_planning.py`<br>`tests/unit/job_target_analysis_plan/test_feedback.py`<br>`tests/unit/job_target_analysis_plan/test_handlers.py` |
