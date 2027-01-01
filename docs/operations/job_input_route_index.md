---
title: "Routes of outside input for the reviewers"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_input_route_index"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Routes of outside input for the reviewers

## Purpose

`job_input_route_index` works out, once and before the reviews start, where outside input enters each C++ program and how it gets
to each function. Reviewers of the independent review club and of the inference review, and both verifiers, look this up with
the tool `query_input_routes`, like any other evidence. The club also orders its areas by it
([rule and preview](../architecture/independent-review-club.md#order-of-the-areas)).

It reads the finished stores of [`job_program_reachability`](job_program_reachability.md) and nothing else of the target, asks no
model and starts no container. [How the index is made](../architecture/reachability-core.md#routes-of-outside-input).

<!-- generated:begin job=job_input_route_index -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

input_route_index

Job: `job_input_route_index`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_input_route_index/job.py#L134) |
| `index` | `index.stores` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_input_route_index/job.py#L114) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_program_reachability` | `program_reachability_summary` | `appsec-review/program-reachability/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `input_route_indexes` | `index` | `appsec-review/input-routes/2` | artifact_only | Not indexed | `query_input_routes` |
| `input_route_summary` | `acceptance` | `appsec-review/input-route-index/1` | artifact_only | Not indexed | `query_input_routes` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/reachability/test_input_routes.py`<br>`tests/unit/job_input_route_index/test_job.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_program_reachability`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_input_route_index"]
  producer0["job_codeql_analysis"]
  input0["codeql_plan_and_summary"]
  input_schema0["appsec-review/codeql-analysis-handoff/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_program_reachability"]
  input1["program_reachability_summary"]
  input_schema1["appsec-review/program-reachability/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  output0["input_route_indexes"]
  output_schema0["appsec-review/input-routes/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["input_route_summary"]
  output_schema1["appsec-review/input-route-index/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->

## When it runs

Always after `job_program_reachability`, next to the indexing of the review data, and before the club. In a run that had
finished its earlier jobs without this one, a restart adds it and keeps those jobs. The jobs from the club on run after it. If
they are on, that includes the seven Lean jobs that follow the inference review, from `job_lean_claim_intake` to
`job_lean_coverage_indexing`. A target without C++ ends as
`not_applicable`. Other languages have no program store, so there are no routes for them, and the tool says so.

## Process

Source: [job](../../src/appsec_review/jobs/job_input_route_index/job.py),
[index](../../src/appsec_review/reachability/input_routes.py) and
[lookup](../../src/appsec_review/retrieval/input_routes.py).

### `index`

1. Take the published store of each C++ database. Name a database without one as a gap.
2. For one store after the other, start a process of its own with a memory limit and a time limit.
3. Collect the places where input enters, and search the known calls from them for the shortest way to each function.
4. Write the index with the hash of its store, and count entry places and functions with a route.

### `acceptance`

1. Record a gap for each build without an index and for what the stores themselves lack.
2. Publish the summary with one row for each build.

## Dataflow

```mermaid
flowchart LR
  databases["list of finished C++ databases"] --> job["job_input_route_index"]
  store["program store of job_program_reachability"] --> job
  job --> index["index for each build"] --> tool["query_input_routes"]
  job --> summary["summary and gaps"] --> tool
  store --> tool
  tool --> reviewers["club, inference review and both verifiers"]
  index --> order["order of the club's areas"]
```

## Settings

`[jobs.job_input_route_index.settings]`

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Whether the reviewers get the index. |
| `build_memory_mb` | 4096 | Memory limit of the process that makes the index of one store. |
| `build_timeout_seconds` | 3600 | Time for one store. |

Measured for a program with 1.1 million functions: 13 seconds, 0.3 GB of memory, 15 MB of index. The limits are far above that.

## Result

`input-routes.json` names for each build its index and its store with their SHA-256, the number of entry places by kind, how many
functions have a known route and how many of these start where the input comes in. `complete` and `input_facts_missing` say whether
the store itself lacked something.

The path of the store is relative to the run's folder. The runs and the metadata folder must stay next to each other, as they are.

## Gaps

- A database without a store, or a store that no index could be made of: named with the reason. The tool then says that there is
  no index for this build. It never answers with an empty list.
- What the store itself is missing is repeated here, because it also limits the routes.
  `query_input_routes` says apart whether the build wasn't read completely, or whether only entry points that the operator declared
  match no function or more than one.
- A full disk or too little memory is a fault of the machine. The step runs once more, and if that fails too, the review
  stops, as with `job_program_reachability`. A restart keeps every finished job.

## Acceptance

1. **A. Inputs:** Each `store.sha256` is the one in the manifest of the store that `job_program_reachability` published.
2. **B. Independent comparison:** Take a few functions that the source shows to handle network data. Follow their routes in the
   source, step by step. Take a call that brings data in, and look it up among the entry places.
3. **C. Gaps:** Compare the gaps with those of `job_program_reachability`.
4. **D. Baseline:** Record functions, entry places and functions with a route, and compare them on the next run of the same build.

## Resume and invalidation

- A run that was frozen without this job can be restarted. The plan shows the job as `new in this version`. It runs if the club or
  the inference review runs again, and no finished job runs again because of it.
- A new version of the index format makes this job run again, and the reviews that aren't finished read the new index. Finished
  reviews that read the old one count as out of date like after any other new input.
- All settings can be changed when a run is restarted.
