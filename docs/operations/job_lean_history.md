---
title: "Tracking external assumptions and Lean declaration history"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_history"]
last reconciled: "cb1943897f01338698eadee7d49d0817f07a9f1e"
---
# Tracking external assumptions and Lean declaration history

## Purpose

Use `job_lean_history` to see which declarations need attention after an external contract
changes. For example, a change to the decimal separator affects a coordinate label, not a
duration conversion. **Current means the submitted metadata matches**, not that a declaration
exists, a proof succeeded, or a model is equivalent to source. The job never compiles Lean,
reads target files, follows evidence references, or changes a finding.

## Dataflow

```mermaid
flowchart LR
  owner["Owner: scope, evidence, revision"] --> contract["Authored contract"]
  contract --> job["job_lean_history"]
  baseline["job_lean_formalization"] --> map["Law and module map"]
  baseline --> audit["Package summary and axiom audit"]
  map --> job
  audit --> job
  prior["Prior declaration digests"] --> contract
  job --> report["lean-history.json"]
  report --> review["Owner reviews changed rows"]
  review -. "Next submission" .-> prior
```

## First submission

Leave `job_lean_formalization` enabled. In the configuration for a **new** run, replace the
existing `[jobs.job_lean_history.settings]` table in `appsec-review.toml` with the following.
Use the exact `law_id` and `module` from the baseline coverage map; the example names are
illustrative. Do not add a second table or edit a run's frozen configuration.

```toml
[jobs.job_lean_history.settings]
enabled = true
assumptions = [
  { id = "decimal", scope = "Presentation uses a decimal point", owner = "UI", revision = "1", evidence_status = "provided", evidence_ref = "format-spec:1" },
]
declarations = [
  { id = "Decimal.format", revision = "1", law_id = "L1", module = "Presentation", assumptions = ["decimal"], depends_on = [] },
  { id = "Coordinate.label", revision = "1", law_id = "L2", module = "Presentation", assumptions = [], depends_on = ["Decimal.format"] },
  { id = "Duration.toMillis", revision = "1", law_id = "L3", module = "Units", assumptions = [], depends_on = [] },
]
```

`provided` requires a nonempty, non-secret `evidence_ref` supplied by the owner. Use `missing`
or `unknown` without a reference otherwise. These are external premises, not Lean axioms.
The package's `#print axioms` audit stays separate under `baseline.axiom_audit`. The submission
accepts up to 256 assumptions, 256 declarations and 256 IDs per reference list. Use unique
IDs per list and acyclic dependencies. An enabled job needs at least one declaration.

## Process

### `compare`

1. Validate the submission and read only the same run's accepted summary and coverage.
2. Match each declaration to its law and module. Compare its revision, assumptions, package,
   toolchain, law summary, linked excerpt metadata and dependency digests in dependency order.
3. Read the accepted report at
   `runs/<run_id>/jobs/job_lean_history/default/current/out/lean_history/lean-history.json`.
   Check `declarations[].state`, `reasons`, `previous_sha256` and `sha256` together.

## Gaps

| State | What to do |
| --- | --- |
| `missing` | Supply the missing baseline, law/module, dependency or assumption evidence. |
| `stale` | Review the changed inputs or stale dependency before accepting a new digest. |
| `unknown` | Establish a first comparison point or resolve uncertain evidence or degraded baseline metadata. |
| `current` | No metadata change was detected against the supplied digest. No proof or source verdict follows. |

Each non-current row produces a provenance gap and the job completes with gaps. Missing or
uncertain evidence prevents a usable digest. A first observation with sufficient metadata
has a digest but no prior comparison. Malformed, foreign or ambiguous documents fail validation.

## Acceptance

1. **A. Inputs:** Check the owner, revisions, evidence references and baseline run identity.
2. **B. Independent comparison:** Compare the declared edges to the owner's contract. Changing
   only `decimal` should affect both formatting rows and leave `Duration.toMillis` current.
3. **C. Gaps:** Reconcile each non-current ID with its reasons and the job gap stream.
4. **D. Baseline:** After review, copy each accepted non-null `sha256` into that declaration's
   optional `previous_sha256` in the next submission (64 lowercase hex digits).

## Resume and invalidation

Keep IDs stable. Bump `revision` when the contract, evidence or declaration changes, including
changes the baseline does not describe. Keep the previous digest until the change is reviewed.
The job does not fetch old runs or automatically accept changes. The runtime reuses or reruns
the whole job; per-declaration comparisons never skip proof work or authorize partial recovery.

<!-- generated:begin job=job_lean_history -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Compare authored external assumptions and Lean declaration dependencies with baseline metadata.

Job: `job_lean_history`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `compare` | `compare.declaration_history` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_history/job.py#L47) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_formalization` | `lean_formalization_summary` | `appsec-review/lean-formalization-summary/1` | current_out | optional | gap |
| `job_lean_formalization` | `lean_formalization_coverage` | `appsec-review/lean-formalization-coverage/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_history` | `compare` | `appsec-review/lean-history/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_history/test_history.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_formalization`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_history"]
  producer0["job_lean_formalization"]
  input0["lean_formalization_summary"]
  input_schema0["appsec-review/lean-formalization-summary/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_formalization"]
  input1["lean_formalization_coverage"]
  input_schema1["appsec-review/lean-formalization-coverage/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  output0["lean_history"]
  output_schema0["appsec-review/lean-history/1"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->
