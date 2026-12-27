---
title: "target_analysis_plan"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_target_analysis_plan"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# target_analysis_plan

## Purpose

Which accepted source scopes need which scanners and build recipes, and which build
relationships can deterministic evidence establish? The planner publishes validated scope,
recipe and topology decisions for later admission. It refuses to let model suggestions suppress
mandatory baseline coverage, invent source ownership/dependencies, authorize execution or
turn advisory environment/history context into native target proof.
The [Windows native lane](windows-msvc-build.md) treats a standalone Visual C++ build point as
a deterministic admission decision. No generated command or solution filename can select a
Windows daemon, authorize a custom MSBuild task, or replace the frozen operator profile.

<!-- generated:begin job=job_target_analysis_plan -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

target_analysis_plan

Job: `job_target_analysis_plan`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `analysis_decisions` | `analysis_decisions.apply_deterministic_rules` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L352) |
| `analysis_decisions` | `analysis_decisions.resolve_ambiguity` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L380) |
| `catalog_summary` | `catalog_summary.load_accepted_catalog` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L321) |
| `catalog_summary` | `catalog_summary.summarize_components` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L336) |
| `plan_acceptance` | `plan_acceptance.index_plan` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L638) |
| `plan_acceptance` | `plan_acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L801) |
| `plan_acceptance` | `plan_acceptance.validate_plan` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_analysis_plan/job.py#L624) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | current_out | required | reject |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | current_out | required | reject |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `analysis_plan` | `plan_acceptance` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `find`, `search`, `trace` |
| `analysis_plan_documents` | `plan_acceptance` | `appsec-review/target-analysis-plan/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `planning_feedback_cache` | `analysis_decisions` | `appsec-review/target-analysis-proposal/3` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "model": {
    "enabled": true,
    "max_input_tokens": 200000,
    "max_output_tokens": 32000,
    "model": "claude-haiku-5-5",
    "provider": "claude-cli",
    "reasoning": "medium",
    "retries": 3,
    "timeout_seconds": 300,
    "workers": 6
  }
}
```

- Role template: `build_engineer_{family}`; family selected by the accepted build.
- Persona: [devops_engineer](../generated/guidance.md#personas-devops_engineer).
- Task prompt: `target_analysis_planning`.
- Runtime skill: [target-analysis-planning](../generated/guidance.md#runtime_skills-target-analysis-planning).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_target_analysis_plan/test_target_analysis_plan_graph.py` |
| live | None declared |
| unit | `tests/unit/job_build_environment_analysis/test_catalog_inputs.py`<br>`tests/unit/job_target_analysis_plan/test_contract.py`<br>`tests/unit/job_target_analysis_plan/test_partitioning.py`<br>`tests/unit/job_target_analysis_plan/test_planning.py`<br>`tests/unit/job_target_analysis_plan/test_feedback.py`<br>`tests/unit/job_target_analysis_plan/test_handlers.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_build_environment_analysis`, `job_source_history_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_target_analysis_plan"]
  producer0["job_build_environment_analysis"]
  input0["build_environment"]
  input_schema0["appsec-review/build-environment-analysis/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_intake"]
  input1["model_preflight"]
  input_schema1["appsec-review/model-preflight/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_review_intake"]
  input2["binary_evidence"]
  input_schema2["appsec-review/binary-evidence-intake/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_review_intake"]
  input3["review_intake"]
  input_schema3["appsec-review/review-intake/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_source_history_analysis"]
  input4["history_documents"]
  input_schema4["appsec-review/source-history-analysis/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["target_artifact_inputs"]
  input_schema5["appsec-review/target-artifact-intake/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["source_files"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_target_catalog"]
  input7["declaration_symbols"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_target_catalog"]
  input8["components"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_catalog"]
  input9["target_documents"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_target_catalog"]
  input10["build_units"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["catalog_documents"]
  input_schema11["appsec-review/target-catalog/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  output0["analysis_plan"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["analysis_plan_documents"]
  output_schema1["appsec-review/target-analysis-plan/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["planning_feedback_cache"]
  output_schema2["appsec-review/target-analysis-proposal/3"]
  job --> output2
  output2 -. schema .-> output_schema2
```

<!-- generated:end -->

## Process

Source: [handlers](../../src/appsec_review/jobs/job_target_analysis_plan/job.py) and
[planning/feedback validation](../../src/appsec_review/jobs/job_target_analysis_plan/planning.py).
Detailed operator interpretation lives in [target analysis planning](target-analysis-planning.md);
the [topology architecture](../architecture/build-topology-and-iterations.md) owns build-graph semantics.

### `catalog_summary`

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

### `analysis_decisions`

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

### `plan_acceptance`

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

## Dataflow

```mermaid
flowchart LR
  catalog["job_target_catalog/*/current/out/catalog_documents"] --> job["job_target_analysis_plan"]
  history["job_source_history_analysis/*/current/out/history_documents"] --> load["catalog_summary.load_accepted_catalog"]
  environment["job_build_environment_analysis/*/current/out/build_environment"] --> load
  job --> load
  load --> summary["catalog_summary.summarize_components"]
  summary --> rules["analysis_decisions.apply_deterministic_rules"]
  rules --> resolve["analysis_decisions.resolve_ambiguity"]
  feedback["bounded_feedback + out/planning_feedback_cache"] <--> resolve
  resolve --> validate["plan_acceptance.validate_plan"]
  validate --> index["plan_acceptance.index_plan"]
  index --> output["current/out/analysis_plan + analysis_plan_documents"]
  feedback -. "bounds / abstention / invalid response" .-> gaps["gaps.jsonl"]
  rules -. "unresolved topology" .-> gaps
```

## Gaps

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
[job interchange](../architecture/job-interchange.md).

## Acceptance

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

## Resume and invalidation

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
identities. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [job-local operational tuning](job-tuning.md), and
[target-analysis-planning](target-analysis-planning.md#tuning-and-whole-job-recovery-job_target_analysis_plan).

## Model usage

`build_planning` selects the [DevOps persona](../generated/guidance.md#personas-devops_engineer)
with the family-specific Build Engineer role because the bounded question is how to prepare
that family's accepted build unit, not whether the application is vulnerable. Roles cover
[native](../generated/guidance.md#roles-build_engineer_native),
[Rust](../generated/guidance.md#roles-build_engineer_rust),
[Go](../generated/guidance.md#roles-build_engineer_go),
[Java](../generated/guidance.md#roles-build_engineer_java),
[Node](../generated/guidance.md#roles-build_engineer_node),
[.NET](../generated/guidance.md#roles-build_engineer_dotnet),
[Python](../generated/guidance.md#roles-build_engineer_python),
[PHP](../generated/guidance.md#roles-build_engineer_php) and
[Wasm](../generated/guidance.md#roles-build_engineer_wasm).
The [registered planning procedure](../generated/guidance.md#runtime_skills-target-analysis-planning)
is selected through the governed worker boundary; Unity is excluded from generic inference.
Request allowlists grant no scanner/component choices in this path. See
[worker prompt contracts](../architecture/worker-prompt-contracts.md) for assembly and authority;
generated declarations above identify model settings without proving a call occurred.
