---
title: "build_environment_analysis"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_build_environment_analysis"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# build_environment_analysis

## Purpose

What environment declarations can be read statically from the accepted setup scripts without
executing them? This job publishes redacted, source-resolving literal/unknown declarations and
bounded coverage for planning. It refuses to identify those declarations as the effective build
environment, native compiler target proof, or evidence that arbitrary shell syntax was evaluated.
For [Windows MSVC](windows-msvc-build.md), the environment contract carries the enabled operator
profile separately from those source declarations. It does not measure Windows tool availability.

Current environment consumers resolve both `build_environment` and `catalog_documents` through
declared `Job.consumes` `Artifact` contracts (`jobs/<upstream>/*/current/out/<artifact>/`). Each
published `attempt_<NNNN>/` directory is sealed read-only (`chmod a-w`) before the atomic
`current -> attempt_<NNNN>` flip, isolating consumers from unsealed in-flight attempts without
mutable pointer JSON files or read-receipt ledgers ([T-5275](../TODO.md)). Explicit optional-prior
evidence resolves its separately admitted exact digest; hash, path-containment and source checks
still apply before stale prior evidence is reported unavailable.

<!-- generated:begin job=job_build_environment_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

build_environment_analysis

Job: `job_build_environment_analysis`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `environment_analysis` | `environment_analysis.analyze_scripts` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_build_environment_analysis/job.py#L425) |
| `environment_analysis` | `environment_analysis.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_build_environment_analysis/job.py#L461) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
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
| `build_environment` | `environment_analysis` | `appsec-review/build-environment-analysis/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/test_build_topology_environment_lifecycle.py`<br>`tests/integration/job_build_environment_analysis/test_build_environment_graph.py`<br>`tests/integration/job_build_environment_analysis/test_build_environment_job_graph.py` |
| live | None declared |
| unit | `tests/unit/job_build_environment_analysis/test_catalog_inputs.py`<br>`tests/unit/job_build_environment_analysis/test_analysis.py`<br>`tests/unit/job_build_environment_analysis/test_contract.py`<br>`tests/unit/job_build_environment_analysis/test_handlers.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_target_catalog`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_build_environment_analysis"]
  producer0["job_target_catalog"]
  input0["target_artifact_inputs"]
  input_schema0["appsec-review/target-artifact-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_target_catalog"]
  input1["source_files"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_catalog"]
  input2["declaration_symbols"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["components"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["target_documents"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["build_units"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["catalog_documents"]
  input_schema6["appsec-review/target-catalog/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  output0["build_environment"]
  output_schema0["appsec-review/build-environment-analysis/1"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->

## Process

Source: [static parser, validator and handlers](../../src/appsec_review/jobs/job_build_environment_analysis/job.py).
The [environment operations page](build-environment-analysis.md) explains planner availability
modes; [input contracts](../architecture/job-input-contracts.md) govern actual accepted reads.

### `environment_analysis`

1. Validate the single step's task order and typed settings; reject attempts to exceed supported
   parser ceilings.
2. Load the published catalog via `Job.consumes` (`jobs/job_target_catalog/*/current/out/`) and
   require its source fingerprint to match the claim. Require target containment; select sorted
   accepted `.sh`, `.bash`, `.bat` and `.cmd` paths with environment/setup/setvars/bootstrap stems.
   Environment analysis and planning share the public catalog-owned
   [`load_accepted_catalog`](../../src/appsec_review/jobs/job_target_catalog/reader.py) reader.
   It resolves declared `catalog_documents` `Artifact` paths from
   `jobs/job_target_catalog/*/current/out/catalog_documents/` (`ctx.inputs(...)` /
   `ctx.read_json_inputs(...)`) and validates catalog/child hashes, path containment, schemas and
   source agreement. The reader accepts up to 512 MiB for the catalog and for each of its child
   documents. This is bounded `Artifact` reader verification, not a grant to read target artifact payloads.
3. Traverse only bounded literal source references to accepted script paths: shell `source`/`.`
   are case-sensitive; batch `call`/`@call` are case-insensitive. Unsupported cross-dialect
   commands produce statement gaps, not source edges. Enforce
   script count, bytes, source depth, assignment count and internal deadline. Never execute
   scripts or discover new paths outside the accepted inventory.
4. Verify each read against its accepted hash. Recognize shell bare/`export` assignments with
   case-sensitive keywords, and batch `set`/`@set` assignments with case-insensitive keywords.
   Cross-dialect forms produce unsupported-statement gaps, not declarations. Dynamic syntax,
   conditions (including shell `until` and batch `@if`) and invocation-dependent sourcing keep
   values unknown. Backslash shell continuations and caret batch continuations taint the script;
   continued lines are not independent assignments or source references. This is not a syntax
   validator or a claim that arbitrary statements have been interpreted.
   Propagate sourcing uncertainty to already scheduled or inspected scripts even at script-count
   or source-depth limits, without another read or traversal slot. Only new reads consume slots;
   a blocked new source reference still produces a bound gap.
5. Redact sensitive names and credential-bearing URLs. Keep raw source hashes and line
   locations; do not publish raw script text or claim a redacted value is known.
6. Validate the environment document's closed schema and coverage invariants. Write bounded
   `build-environment.json` under `out/build_environment/`, stream deduplicated reason strings as
   canonical `appsec-review/producer-gap/1` (`producer_reported_gap`) records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`) with `COMPLETED_WITH_GAPS`
   when any remain, seal `jobs/job_build_environment_analysis/default/attempt_<NNNN>/` read-only
   (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.
7. Missing/changed accepted files, a reader violating its byte contract, a catalog source
   mismatch or oversized publication raise `BuildEnvironmentAnalysisFailed`, not partial success.
   Earlier catalog loader failures retain their shared `ValueError` or integrity exception; they
   are not translated into the job-specific class.

## Dataflow

```mermaid
flowchart LR
  catalog["job_target_catalog/*/current/out/catalog_documents/"] --> job["job_build_environment_analysis"]
  job --> analyze["environment_analysis.analyze_scripts"]
  scripts["accepted script paths + raw hashes"] --> analyze
  analyze --> declarations["declared / unknown / redacted"]
  analyze -. "bounded parser reasons" .-> reasons["environment.gaps"]
  declarations --> publish["environment_analysis.publish_handoff -> out/build_environment/"]
  reasons --> publish
  publish --> output["chmod a-w + atomic current -> attempt_<NNNN>"]
  publish -. "producer_reported_gap" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  gaps --> output
  scripts -. "changed / missing" .-> failure["BuildEnvironmentAnalysisFailed"]
```

## Gaps

At `environment_analysis.publish_handoff`, `gap_records` streams every bounded analysis reason to
`gaps.jsonl` (`appsec-review/producer-gap/1`) as `producer_reported_gap`, `retryable=False`;
script-path reasons retain their original case-sensitive path as `scope_id`, including root-level
uppercase script extensions. Global reasons have no scope. This parser's declarations are advisory
by design, but the missing coverage still needs a walk decision.

| Reason in the artifact | Emission condition |
| --- | --- |
| `script_count_exhausted`, `assignment_count_exhausted`, `internal_environment_deadline` | Selection, assignment or internal elapsed-time bound reached. |
| `script_byte_bound`, `source_depth_or_script_bound`, `declaration_value_byte_bound` | Script, traversal or literal-value bound prevents complete interpretation. |
| `unsupported_script_encoding`, `unsupported_script_statement` | Bytes or statements fall outside the static grammar. |
| `unresolved_script_context_or_condition`, `unresolved_sourcing`, `unresolved_declaration_value` | Invocation context, reference or value cannot be established statically. |
| PowerShell unsupported statement | An accepted `.ps1` file exists; it is not interpreted. |

Sensitive declarations have `status=redacted` and no value; redaction is not itself a fabricated
parser gap. No selected scripts and no gaps is `not_applicable` within the accepted inventory,
not a whole-target absence claim. Unexpected errors, framework deadlines or killed tasks are
failed attempts rather than the parser's named internal deadline. Canonical failure handling is
defined in [job interchange](../architecture/job-interchange.md).

## Acceptance

1. **A. Inputs:** Compare the consumed `job_target_catalog` `current` attempt identity, artifact
   and source hashes with the claim. Confirm every inspected and sourced path belongs to that
   accepted inventory.
2. **B. Independent comparison:** Count eligible scripts and declared assignments from source
   lines without executing them. Compare inspected/omitted counts, source hashes and sample
   line numbers; check that a conditional/sourced assignment remains unknown and sensitive
   content is absent from the published document.
3. **C. Gaps:** Group canonical `gaps.jsonl` records by reason and script scope; compare exhaustion
   counts with actual eligible scripts/assignments. Unsupported PowerShell or dynamic syntax is a
   coverage cost, not automatically an expected gap. Stop on unlisted causes.
4. **D. Baseline:** After acceptance checks, run `stepwise.py accept` and record corpus namespace
   and saved baseline of script/declaration counts, coverage and redaction dispositions.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_build_environment_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (including the static `RULES` identity and effective parser bounds up to
compatible `[operational.*]` tuning), `input_identity`, and the upstream `job_target_catalog`
`current` attempt match ([jobs and runtime](../architecture/jobs-and-runtime.md)). Topological
`--restart-from-job` unlinks `current` on `job_build_environment_analysis` and all transitive
descendants while preserving historical `attempt_<NNNN>` directories and valid upstream `*/current`
symlinks; any rerun executes in full inside a fresh `attempt_<NNNN>/` directory with no per-script
persistent cache, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. Planner reuse additionally rechecks the signed environment availability
contract and exact reference: stale deliberately optional prior evidence becomes unavailable;
missing or changed expected-current evidence blocks planning. See
[job-local operational tuning](job-tuning.md) and
[build-environment-analysis](build-environment-analysis.md#tuning-and-whole-job-recovery-job_build_environment_analysis).
