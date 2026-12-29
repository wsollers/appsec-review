---
title: "Program stores for the reachability check"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_program_reachability"]
last reconciled: "1f353ec55f6c293cf2fec8e10bbac7accfc33859"
---
# Program stores for the reachability check

## Purpose

`job_program_reachability` builds one program store for each finished C++ CodeQL database of the run. The store holds every
function, call, untrusted input and known gap of that build. `job_inference_security_review` reads it to decide which issues
untrusted input can reach before it pays for their vetting. What the answers mean is in the
[reachability core](../architecture/reachability-core.md).

For each database the job

1. uses the published store, if one was made from the same inputs;
2. otherwise checks the disk space and runs the query pack `rules/codeql-program-calls/cpp` in the CodeQL container that analysed
   the database: a native Windows container for a database of a Windows Docker host, otherwise a Linux container without network;
3. turns the results into a store, in a separate process with a memory limit;
4. publishes it in `<metadata directory>/program-stores/<database identity>/`, and a summary as an artifact of the run.

The finished database is never written. CodeQL writes only to a working copy, which is deleted in every case, also after a failure.
The job asks no model and runs no target code.

<!-- generated:begin job=job_program_reachability -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

program_reachability

Job: `job_program_reachability`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_program_reachability/job.py#L259) |
| `analyse` | `analyse.databases` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_program_reachability/job.py#L232) |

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
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `program_reachability_summary` | `acceptance` | `appsec-review/program-reachability/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | `tests/test_live_program_reachability_job.py` |
| unit | `tests/reachability/test_published_stores.py`<br>`tests/unit/job_program_reachability/test_importing.py`<br>`tests/unit/job_program_reachability/test_job.py`<br>`tests/unit/job_program_reachability/test_queries.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_codeql_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_program_reachability"]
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
  producer7["job_language_build"]
  input7["topology_refinement_inputs"]
  input_schema7["appsec-review/build-topology-refinement/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_language_build"]
  input8["build_actions"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_language_build"]
  input9["jvm_build_actions"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_language_build"]
  input10["language_build_receipts"]
  input_schema10["appsec-review/language-build-handoff/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_language_build"]
  input11["build_workspaces"]
  input_schema11["application/octet-stream"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_codeql_analysis"]
  input12["codeql_database"]
  input_schema12["appsec-review/codeql-database-dir/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_codeql_analysis"]
  input13["codeql_plan_and_summary"]
  input_schema13["appsec-review/codeql-analysis-handoff/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_codeql_analysis"]
  input14["codeql_graph_export"]
  input_schema14["appsec-review/codeql-graph-export/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  output0["program_reachability_summary"]
  output_schema0["appsec-review/program-reachability/1"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->

## Settings

`[jobs.job_program_reachability.settings]`. The threads and the memory to start with come from `job_codeql_analysis`. The defaults
are meant for small programs and for programs with more than a million functions.

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false`: the job builds nothing. Stores that are already published are still read. |
| `attempts` | 2 | Tries of a query within one attempt of the job. The next try gets `max_memory_mb`. |
| `max_memory_mb` | 12288 | The most memory for CodeQL. On Linux it also has to fit into `[review_policy.resources]`. |
| `query_timeout_seconds` | 7200 | Time for one query. |
| `build_memory_mb`, `build_timeout_seconds` | 8192, 14400 | Limits of the process that makes the store. |
| `free_disk_mb` | 20480 | The job starts only with this much free space plus twice the size of the database. A query is stopped when half of it is left. |
| `database_growth_mb` | 25600 | A query is stopped when CodeQL's working files have grown by this much. |

The databases of a run are done one after another.

**Cost.** Queries that were run by hand on two databases of 2.6 GB with about 1.2 million functions each took 25 to 40 minutes per
database, with 5 to 14 threads and a peak of 5 to 7 GB. The export took about 20 minutes and loading 2. This job wasn't run on
databases of that size yet; with the default of 4 threads and 8 GB it can take longer.

## When a query fails

`gaps`, `functions`, `calls` and `roots` are required. If one of them has no result after the last try, the job fails, the run stops
and the paid review doesn't start. The other queries are optional: without them the store is published, says which one is missing,
and leaves more functions `unknown`. A later run doesn't reuse such a store. It runs the missing queries again.

| Gap or error | What to do |
|---|---|
| `no binary evidence` | Nothing, if there is none. Otherwise see [below](#binary-evidence). |
| `no compile list` | The build recorded no list of the files it compiled, so a file that the database lacks can hide a caller. |
| `the query NAME has no result` | The reason is behind it. Give it more memory or time and restart the run. |
| `the C++ database of SCOPE did not finish` | Its functions have no answer. See `job_codeql_analysis`. |
| Not enough disk space | The message says how much is needed and where. |

## Restart and reuse

- Every finished query is kept in `<metadata directory>/program-results/`, with its hash. A restart, or another run with the same
  database, runs only what is missing. If a Windows container is killed, the results of the group of queries it was working on are lost.
  A Linux container keeps every query that finished.
- A changed query pack, changed code that builds the store, another database, other declared entry points or other binary evidence
  need a new store. A changed query also runs again. None of them invalidates `job_codeql_analysis` or anything before it.
- A run that was frozen before this job existed can be restarted. With `enabled = true`, this job, `job_inference_security_review`
  and everything after it run; accepted jobs before that are kept. To keep the finished vetting too, set `enabled = false` in the
  overlay of the host.
- Runs with the same database share its store. The first one builds it and the others wait.
- A store that is deleted after the job was accepted isn't noticed by a restart: the job counts as done and the vetting finds no
  store. [Import it](#take-over-a-store-from-another-host) again, or rerun this job as described in
  [targeted parent re-execution](recovery-repair.md).
- Older store files of a database stay in its folder. Only those in `manifest.json` are read.

## Take over a store from another host

```bash
python -m appsec_review.reachability import \
    --from OTHER/program-stores/DATABASE-IDENTITY --run runs/RUN-ID --metadata-root runs/metadata
```

The run's CodeQL job must have finished. The store is taken only if this run would build the same one: same database identity,
query pack, code that builds stores, CodeQL release, source fingerprint, declared entry points and binary evidence. The content of the
store is checked as well. There is no option to skip a check. A store that was loaded and published by hand has no record of
what it was made from, so it is refused; let the job build a new one.

## Binary evidence

Facts from the linked binaries are optional. Put the `*.jsonl` files into
`<metadata directory>/program-evidence/<database identity>/`; the format is in the
[reachability core](../architecture/reachability-core.md#evidence-from-binaries). They name functions by the keys of a store, so there has
to be a store first. The next run then only builds the store again and starts no container.

## Live test

`tests/test_live_program_reachability_job.py` runs the job with real CodeQL on a small program, in a Linux and in a Windows container.
Its first lines say what the Windows case needs.
