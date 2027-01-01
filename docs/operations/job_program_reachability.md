---
title: "Program stores for the reachability check"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_program_reachability"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Program stores for the reachability check

## Purpose

`job_program_reachability` builds one program store for each finished C++ CodeQL database of the run. The store holds every
function, call, untrusted input and known gap of that build. `job_inference_security_review` reads it to decide which issues
untrusted input can reach before it pays for their vetting. `job_owasp_control_assessment` reads it to show a question the
[callers of its function and what the function calls](../architecture/owasp-control-workbench.md#callers-from-the-program-stores). A pass can rest
on callers only if [no store has a gap about the function](../architecture/owasp-control-workbench.md#a-pass-that-rests-on-callers),
so a store with fewer gaps also settles more of those questions. What the answers mean is in
the [reachability core](../architecture/reachability-core.md).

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
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_program_reachability/job.py#L399) |
| `analyse` | `analyse.databases` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_program_reachability/job.py#L365) |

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
| `job_linked_binary_index` | `linked_binary_index_summary` | `appsec-review/linked-binary-index/1` | current_out | optional | gap |
| `job_linked_binary_index` | `linked_binary_recordings` | `appsec-review/recorded-binary-index/1` | current_out | optional | gap |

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
| unit | `tests/reachability/test_published_stores.py`<br>`tests/unit/job_program_reachability/test_gate.py`<br>`tests/unit/job_program_reachability/test_importing.py`<br>`tests/unit/job_program_reachability/test_job.py`<br>`tests/unit/job_program_reachability/test_linked_binaries.py`<br>`tests/unit/job_program_reachability/test_queries.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_codeql_analysis`, `job_linked_binary_index`.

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
  producer15["job_linked_binary_index"]
  input15["linked_binary_index_summary"]
  input_schema15["appsec-review/linked-binary-index/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_linked_binary_index"]
  input16["linked_binary_recordings"]
  input_schema16["appsec-review/recorded-binary-index/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  output0["program_reachability_summary"]
  output_schema0["appsec-review/program-reachability/1"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->

## Process

Source: [job](../../src/appsec_review/jobs/job_program_reachability/job.py),
[queries, parts and retries](../../src/appsec_review/jobs/job_program_reachability/queries.py),
[container](../../src/appsec_review/jobs/job_program_reachability/container.py) and
[published stores](../../src/appsec_review/reachability/published.py).

### `analyse`

For each finished C++ database, one after another:

1. Take the lock of the database, or wait for the run that holds it.
2. Use the published store if one was made from the same inputs. Then steps 3 to 5 are skipped.
3. Check the disk space, and run the query pack `rules/codeql-program-calls/cpp` in the CodeQL container that analysed the
   database: a native Windows container for a database of a Windows Docker host, otherwise a Linux container without network.
   Results that are kept from an earlier attempt aren't asked for again.
4. Turn the results into a store, in a separate process with a memory limit.
5. Publish it in `<metadata directory>/program-stores/<database identity>/`, and delete the working copy.

If a database gets no store, the others are still done, and then the job fails.

### `acceptance`

1. Write one document for each database: its store files with their hashes, the queries and the gaps.
2. Record every gap. Those of missing queries can be retried, so a restart runs the job again. An empty result that can be right is kept and not
   retried.
3. Publish the summary. The status is `SUCCEEDED`, `COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE` if there is no C++ database or the
   job is switched off.

## Dataflow

```mermaid
flowchart LR
  database["finished C++ database"] --> copy["working copy"] --> queries["query pack in the CodeQL container"]
  queries --> results["kept results"] --> build["build process"]
  source["source files and compile list"] --> build
  evidence["files with binary evidence, optional"] --> build
  build --> store["program store"] --> summary["job_program_reachability summary"]
  linked["job_linked_binary_index, optional"] --> convert["conversion with the functions of the store"]
  store --> convert -- "builds the store again" --> build
  summary --> gate["job_inference_security_review"]
  store --> gate
  summary --> owasp["job_owasp_control_assessment"]
  store --> owasp
```

## Settings

`[jobs.job_program_reachability.settings]`. The threads and the memory to start with come from `job_codeql_analysis`. The defaults
are meant for small programs and for programs with more than a million functions.

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false`: the job builds nothing. Stores that are already published are still read. |
| `accepted_empty_tables` | `[]` | Tables that are rightly empty in one large database, see [below](#empty-tables-in-a-large-program). |
| `clean_full_builds` | `[]` | Identities of imported databases that a clean full build made, see [below](#files-that-a-build-didnt-compile). |
| `attempts` | 2 | Tries of a query, or of one part of it, within one attempt of the job. |
| `max_memory_mb` | 16384 | The most memory for CodeQL. It also has to fit into `[review_policy.resources]` on Linux and into the memory of the container host on Windows. If that leaves less, the job writes the event `PROGRAM_MEMORY_LIMITED`. |
| `query_timeout_seconds` | 7200 | Time for the first try of a query or part. |
| `query_total_timeout_seconds` | 86400 | Time for all tries and parts of one query together. Each query has this time for itself, so a database with several heavy queries can take a multiple of it. It isn't remembered: a restart of the job gives every unfinished query the whole time again. After it no further part starts. What the finished parts found is kept, and a restart runs only the others. |
| `memory_wait_seconds` | 3600 | Windows only: how long the queries of one database wait, together, for [free memory on the container host](#free-memory-on-a-windows-host). |
| `wait_timeout_seconds` | 86400 | How long the job waits for another run that is making the store of the same database. |
| `build_memory_mb`, `build_timeout_seconds` | 8192, 14400 | Limits of the process that makes the store. |
| `free_disk_mb` | 20480 | The job starts only with this much free space plus twice the size of the database. A query is stopped when half of it is left. |
| `database_growth_mb` | 25600 | A query is stopped when CodeQL's working files have grown by this much. |

A host can raise the limits, from `attempts` to `database_growth_mb` but not `wait_timeout_seconds`, in its private file
`data/local-exclusions.toml`, also for a run that already started. In a program with more than a million functions `pointer_calls`
can pass the default growth, and splitting it doesn't help, because every part still follows the data through the whole program.
On Windows the container's own disk has to be larger too, and `D:` or wherever Docker keeps its data needs that much free space for
each container that may run at once:

```toml
[jobs.job_codeql_analysis.settings.windows_analysis]
disk_gb = 300        # default 120
concurrency = 1

[jobs.job_program_reachability.settings]
database_growth_mb = 245760
query_timeout_seconds = 14400
```

The databases of a run are done one after another.

**Cost.** The job was run on two builds of one program, with 0.9 and 1.1 million functions and databases of 2.6 GB, with 4 threads
and a container of its own for each long query. The queries took 100 to 110 minutes per database, about 25 of them for each of the
four long ones, with a peak of 7.5 GB. By hand with 14 threads, on a working copy that all queries shared, they took 25 to 40
minutes. Making the store of the smaller build from the results took 8 minutes. Other programs of that size can need more memory.

## When a query fails

`gaps`, `functions`, `calls`, `roots` and `shapes` share their slow steps, so they run in one container. Each of the others has
containers of its own. A query that ran out of memory gets up to `max_memory_mb` in its next try, and one that ran out of time gets
twice the time.

`pointer_calls`, `input_parameters` and `input_returned` follow data through the whole program. If one of them is still too
much, it runs in 8 parts, and a part that is too much is split again, down to a 64th of the program. Each part answers for some of the
source lines and still sees the whole program. Where CodeQL can follow the data exactly, the parts together find what one run would.
Where there is too much data for that it approximates, and the results can differ in both directions: a part can find flows that a
single run leaves out, and a single run can report approximate flows that no part does.

If a part fails for good, the others still run. The job gives up early only if no part has finished after `attempts` failures, or
if the container itself keeps failing.

`gaps`, `functions`, `calls` and `roots` are required. If one of them has no result after the last try, the job fails, and
`job_inference_security_review`, `job_owasp_control_assessment` and everything after them don't start. That includes
`job_independent_review_club`, which waits for the OWASP results, and the finding dossiers and the threat model. This is intended:
the later jobs need the stores anyway, and results made without them would have to be paid for again. If another query or a part of one has no result, the store is published with what there is and says what is
missing.

**Such a store holds no finding back.** Any missing query, and any table that is empty although every program has rows in it, can
make used code look unused. The same goes for an [empty table in a large program](#empty-tables-in-a-large-program). So the run
gets a gap that starts with `reachability:` and names the queries and parts, and the check of the findings treats the store as
missing. A restart of the run asks only for what is missing. Errors that the compiler met and code that was lost in them are not
missing queries: they are gaps of the program, make functions `unknown`, and don't have this effect.

### Empty tables in a large program

A program with 1000 or more functions of its own with a body nearly always has rows in `pointer_calls`, `input_parameters` and
`input_returned`. If one of them is empty, the review stops, because the result may be wrong. There is one exception: the last two
follow only input of the kinds `network`, `remote`, `ipc` and `file`. If `inputs` has rows and all are of the kinds `user_interface`,
`environment`, `command_line`, `registry`, `database` or `local`, both are rightly empty. Then nothing stops, and a gap of the job
names the tables and the kinds. An input of any other kind keeps the stop.

An empty table can also be right if `inputs` is empty, for example if only declared functions get input. The result is kept, so a
restart changes nothing and runs no query again. To go on:

1. Look at `rows` in the summary of `job_program_reachability`, and check that the program really has no such calls or input.
2. If so, accept the table for this database in the host's private file `data/local-exclusions.toml`. The gap has the entry to copy:

   ```toml
   [jobs.job_program_reachability.settings]
   accepted_empty_tables = ["DATABASE-IDENTITY:input_parameters"]
   ```

3. Restart the run. The job makes the store again from the kept results. The store and the summary record the table under
   `accepted_empty`, and the job has a gap that says so.
4. If the result is wrong, remove it from `<metadata directory>/program-results/<database identity>/` and rerun the job as described in
   [targeted parent re-execution](recovery-repair.md).

An entry holds for one table of one database only. If the table has rows, a gap says that the entry isn't needed. If the run has no such
database, the job writes the event `PROGRAM_ACCEPTED_TABLES_UNUSED`.

### Files that a build didn't compile

A finding in a file that isn't part of the build is held back. For an imported database, the extractor's logs show which files the
build compiled. They lack a file that an incremental or cached build took from an earlier one, and a file that a compiler built which
CodeQL doesn't follow. So the list is used only if something shows that it has all files:

- **The debug symbols (PDB) of the build**, if the run has them. They name the source files of the linked code. If they name a
  source file that would count as not built, the list isn't used, and a gap names the files. If all such files are headers, CodeQL
  failed in the files that include them: the list is used, but no header counts as not built. Both hold for a declared build too.
  PDBs that can't be read, or that name less than half of the compiled files, show nothing. A stripped PDB names no source files. It
  is passed over if the full PDB of the same link was read.
- **Your word**, if there is no such PDB. If the database is from a clean full build, add its identity in the host's private file
  `data/local-exclusions.toml` and restart the run. The gap has the entry to copy:

  ```toml
  [jobs.job_program_reachability.settings]
  clean_full_builds = ["DATABASE-IDENTITY"]
  ```

Without the list, no finding is held back because its file isn't built, and everything else works as before. `whole_build` in the
store's manifest and in the summary says what showed it: `debug symbols`, `operator` or `not shown`. It is empty if the run made the
build itself, or if there is no list. If the run has no database with a declared identity, the job writes the event
`PROGRAM_CLEAN_BUILDS_UNUSED`.

## Gaps

| Gap or error | What to do |
|---|---|
| `no binary evidence` | Nothing, if there is none. Otherwise see [below](#binary-evidence). |
| `what the linked binary X says about calls isn't used` | The reason follows. The store is as if the binary hadn't been read. See [below](#from-the-review-itself). |
| `may be empty although the query finished` | Nothing, if the program really gets no input of another kind than the gap names. See [empty tables](#empty-tables-in-a-large-program). |
| `no compile list` | The build recorded no list of the files it compiled, or some of the extractor's logs of an imported database (`log/extractor`) are missing, cut or have more than one command. So a file that the database lacks can hide a caller, and no finding is held back because its file isn't built. |
| `the list of the build's N compiled files comes from the extractor's logs` | Nothing, if the build's debug symbols name no other file. If they name headers that the database doesn't have, look for `catastrophic error` in the extractor's logs: on Windows, CodeQL can't open a header if the path that the `#include` lines add up to has 260 characters or more, unless its image [has the fix](../../containers/tools/codeql/README.md#header-paths-of-260-or-more-characters). If it was only declared, check that the build was a clean full one: findings in files that it didn't compile are held back as not built. |
| `the extractor's list of N compiled files isn't used, because nothing shows that it has all files` | [Declare the build](#files-that-a-build-didnt-compile) if it was a clean full one. Otherwise nothing is held back because its file isn't built. |
| `the extractor's list of N compiled files isn't used: the build's debug symbols name N more source files` | Make the database again from a clean full build that uses only compilers that CodeQL follows. |
| `the query NAME has no result` | The reason is behind it. Give it more memory or time and restart the run. |
| `the Windows container host has N MB of free memory` | Restart the run when the host is less busy, or raise `memory_wait_seconds`. |
| `the free memory of the Windows container host isn't known` | The queries got only 4096 MB. That is no problem if they finished. A query that needs more isn't tried again as a whole. For a large program, make sure that `docker info` on that host reports its memory. |
| `the query NAME is incomplete` | Some of its parts have no result. Restart the run to try the missing parts again. |
| `the query NAME has an empty result` | Every program, or every program of this size, has rows in that table, so nothing is held back. For `pointer_calls`, `input_parameters` and `input_returned` the result can be right, and a restart alone changes nothing: see [empty tables in a large program](#empty-tables-in-a-large-program). For the others it can't be right: restart the run, which runs the query again, and if the table stays empty, look at the database and at `rows` in the summary. |
| `NAME is empty ... The operator accepted that` | Nothing. It is there so that the report shows it. |
| `accepted_empty_tables names NAME of this database without need` | Remove the entry from the host's private file. |
| `the query inputs finished and found no function that reads outside data` | Only the declared entry points count as input. Declare the others too, if the program has more. This doesn't stop the review. |
| `no function is known where the program starts or gets input`, `no function is known that gets input` | The store holds no finding back, and a restart alone doesn't change that. It is a library, or a program whose input CodeQL doesn't recognise. [Declare the functions that receive the input](job-tuning.md#shared-timeouts) in the host's private file, then restart. The gap also names declared functions that this build doesn't have. |
| `the declared entry point NAME in PATH matches no function` | The reason is behind it. Correct the entry, or leave it if only another build has the function. |
| `the program store ... lacks facts, so it can't hold a finding back` | The queries behind it have one of the reasons above. |
| `another process is making the store` | The wait was longer than `wait_timeout_seconds`. |
| `the C++ database of SCOPE did not finish` | Its functions have no answer. See `job_codeql_analysis`. |
| Not enough disk space | The message says how much is needed and where. |

### Free memory on a Windows host

On Linux the review reserves the memory of a container. On a Windows container host nothing does, and other work can use it up. So
before each query the container looks at the free memory of the host. It keeps `memory_overhead_mb` of the CodeQL job and another
2048 MB apart, and the query gets what is left, up to the amount it asked for.

- If that is less than the ordinary `ram_mb`, the query waits. After `memory_wait_seconds` it starts with less, but not with less
  than 4096 MB.
- If there is still not that much, the query has no result, and the others that are left aren't started. It isn't run in parts,
  since smaller parts don't free any memory.
- If the numbers can't be the host's memory, the query doesn't wait and gets only 4096 MB: Windows or Docker gives none, or the
  total isn't what `docker info` says, or more is free than there is. The job then writes the event `PROGRAM_HOST_MEMORY_UNKNOWN`
  and a gap with the reason. A query that needs more isn't tried again as a whole, because it would get no more: it runs in parts,
  or has no result.
- A container with Hyper-V isolation has a memory of its own, which Windows reserves when it starts. So the query gets all it
  asked for and doesn't wait.
- A container that is killed before it could say how long it waited has used up its whole waiting time.

The event `PROGRAM_QUERY_FINISHED` says under `host_memory` what was free, what the query got and how long it waited. Work that
starts after a query did can still take the memory away from it.

## Acceptance

1. **A. Inputs:** Every finished C++ database of `job_codeql_analysis` has one document in the summary, with the same database
   identity. A database that did not finish has a gap.
2. **B. Independent comparison:** Take a few functions from the source, among them one that reads input, and check by hand that the
   store has them with the right callers.
3. **C. Gaps:** Compare each gap with the table above and the expected gaps of the walk. A gap that starts with `reachability:` in
   `job_inference_security_review` means that the store holds nothing back.
4. **D. Baseline:** Record `rows` of the summary, the time, memory and parts of each query, and the counts of reachable, unknown and not
   reachable findings. `rows` has the size of every table, also 0, and stays the same when the store is reused. Compare them on the next run with the same database.

## Resume and invalidation

- Every finished query is kept in `<metadata directory>/program-results/`, with its hash. A restart, or another run with the same
  database, runs only what is missing. A restart runs this job again as long as a query or part is missing. If a Windows container
  is killed, its results are lost: those of the first five queries, or of one query or part. A Linux container keeps every query
  that finished. A result names its database and CodeQL release, and one of another database or release isn't used. Results of
  earlier versions of this job name neither and are used.
- A changed query pack, changed code that builds the store, another database, other declared entry points, other accepted empty
  tables, another declaration of a clean full build or other binary evidence need a new store. So an update of that code builds the store of each
  database once more, from the kept query results. A changed query also runs again. None of them invalidates
  `job_codeql_analysis` or anything before it.
- A run that was frozen before this job existed can be restarted with `review-restart`. With `enabled = true`, the plan shows this
  job as `new in this version, runs for the first time` when a job that runs again reads it, or when you name it with
  `--rerun-job`. The jobs that depend on it run again too, among them `job_inference_security_review` and
  `job_owasp_control_assessment`; accepted jobs before that are kept. The OWASP job then asks the questions again whose package has
  changed, and only identical requests use their paid answers. To keep the finished vetting and OWASP answers too, set
  `enabled = false` in the overlay of the host.
- Runs with the same database share a store only if everything else it is made from is the same too. The first run builds it, and
  the others wait. The wait ends when the run is stopped, and says every ten minutes what it waits for.
- The summary of the job names the store files of its run with their hashes, and the run reads only those. Another run with other
  declared entry points makes its own store in the same folder and changes nothing for the first one.
- If a named file is deleted or changed after the job finished, a restart doesn't build it again, because the job counts as done.
  The run then has no store for that database, with a named gap. [Import](#take-over-a-store-from-another-host) the same store
  again, or rerun this job as described in [targeted parent re-execution](recovery-repair.md).
- Store files are never deleted, because another run may name them. `manifest-*.json` lists the store of one set of inputs.
  `manifest.json` is only for stores that were published by hand; a run reads it if this job didn't run.

## Take over a store from another host

```bash
python -m appsec_review.reachability import \
    --from OTHER/program-stores/DATABASE-IDENTITY --run runs/RUN-ID --metadata-root runs/metadata
```

The run's CodeQL job must have finished. The store is taken only if this run would build the same one: same database identity,
query pack, code that builds stores, CodeQL release, source fingerprint, declared entry points, accepted empty tables, declared
clean full build and binary evidence. The content of the store is checked as well. There is no option to skip a check. A store that was loaded and published
by hand has no record of what it was made from, so it is refused; let the job build a new one.

The command also refuses while another process is making the store of that database. It prints under `next` what the run does with
the store. If the job of the run hasn't run yet, it takes the store. If it has finished, the run uses the store only if it is the
same file that the job named; otherwise the job has to run again.

## Binary evidence

Facts from the linked binaries are optional. They come from the review itself, from files that you put on the host, or both. A store
names in its manifest and in the job's summary what it was built with, and other evidence makes another store.

### From the review itself

If [`job_linked_binary_index`](job_linked_binary_index.md) is on and read binaries of the build, this job adds what they say:

1. It builds the store without them. A store that is already published is taken instead only if it has the same evidence.
2. A second process converts each recording with the functions of that store and builds the store again with the result. It needs
   the free disk space of `free_disk_mb` and twice the size of the first store.
3. Only the second store is published. `linked_binaries` in the summary has the counts for each binary.

A recording belongs to a database only if the build's receipt says so. One that can't be read or converted is left out with a gap, and
the others are still used. If the second step fails as a whole, the first store is published with a gap for each binary. After a
machine fault, such as too little memory, the step is tried once more first. A later run of the job tries again in both cases.

If the job is on but has no accepted output, a gap names `of this build` instead of a binary, and the store is built without these
facts. This job runs again by itself once `job_linked_binary_index` has an output. There is no such gap if that job is off.

These files never close an open call, because the job doesn't say that they are all binaries of the build.

### Files on the host

Put the `*.jsonl` files into
`<metadata directory>/program-evidence/<database identity>/`; the format is in the
[reachability core](../architecture/reachability-core.md#evidence-from-binaries). They name functions by the keys of a store, so there has
to be a store first. The next run then only builds the store again and starts no container.

`binaries.txt` in the same folder can list the SHA-256 of every binary of the build, one per line. That is your statement that there
are [no others](../architecture/reachability-core.md#the-binaries-of-a-build), and only then can evidence close an open call. It counts
for the binaries of the review too. One that isn't in the list isn't used, with a gap.

If a file is about the same binary as a recording of the review, the file is used.

## Live test

`tests/test_live_program_reachability_job.py` runs the job with real CodeQL on a small program, in a Linux and in a Windows container.
Its first lines say what the Windows case needs.
