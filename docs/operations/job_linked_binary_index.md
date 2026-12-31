---
title: "Linked binaries of a Windows build"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_linked_binary_index"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Linked binaries of a Windows build

## Purpose

`job_linked_binary_index` reads the programs and DLLs that a Windows build script linked, each with its PDB. The tool
`peelf-index` finds the calls in the machine code and where calls through pointers can go.
[`job_program_reachability`](job_program_reachability.md#binary-evidence) then adds this to its stores as
[binary evidence](../architecture/binary-evidence.md). There it can only add possible calls or open calls. It never closes one.

The binaries aren't run. The job asks no model, and its containers have no internet access.

<!-- generated:begin job=job_linked_binary_index -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

linked_binary_index

Job: `job_linked_binary_index`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_linked_binary_index/job.py#L225) |
| `index` | `index.binaries` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_linked_binary_index/job.py#L151) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `linked_binary_index_summary` | `acceptance` | `appsec-review/linked-binary-index/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `linked_binary_recordings` | `index` | `appsec-review/recorded-binary-index/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/reachability/test_recorded_index.py`<br>`tests/unit/job_linked_binary_index/test_index_runner.py`<br>`tests/unit/job_linked_binary_index/test_job.py`<br>`tests/unit/job_linked_binary_index/test_settings.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_language_build`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_linked_binary_index"]
  producer0["job_language_build"]
  input0["topology_refinement_inputs"]
  input_schema0["appsec-review/build-topology-refinement/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_language_build"]
  input1["build_actions"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_language_build"]
  input2["jvm_build_actions"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_language_build"]
  input3["language_build_receipts"]
  input_schema3["appsec-review/language-build-handoff/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_language_build"]
  input4["build_workspaces"]
  input_schema4["application/octet-stream"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  output0["linked_binary_index_summary"]
  output_schema0["appsec-review/linked-binary-index/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["linked_binary_recordings"]
  output_schema1["appsec-review/recorded-binary-index/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->

## When it runs

The job is off by default, and a job that is off isn't in the graph. With `enabled = true` it starts after `job_language_build`,
next to CodeQL. If the build made no Windows binaries, for example on Linux, it ends as `not_applicable` and starts nothing. ELF
files aren't read.

## Process

Source: [job](../../src/appsec_review/jobs/job_linked_binary_index/job.py),
[choice of the binaries](../../src/appsec_review/jobs/job_linked_binary_index/selection.py),
[container](../../src/appsec_review/jobs/job_linked_binary_index/container.py),
[program in the container](../../src/appsec_review/jobs/job_linked_binary_index/index_runner.py) and
[recording](../../src/appsec_review/reachability/recorded_index.py).

### `index`

#### Which binaries are read

Everything is taken from the build's receipt and from the files. In doubt a file is left out and the summary names it.

1. The build ran a Windows build script and succeeded, and it recorded the CodeQL database that was made while it ran.
2. The binary has a PDB with the same GUID and age, and that PDB is a file of the build too.
3. The PDB names at least one source file below the build's source folder. A ready-made DLL of someone else doesn't.
4. Of several copies of one link, one is read.

By default there is no limit. `binaries` and `max_binaries` choose fewer.

#### How one binary is read

1. A new container gets the binary, the PDB and the review's own small programs, which check the hashes, the free disk space and
   the free memory first. If one is wrong, the tool isn't started. The two files of the build lie in a folder of their own under
   fixed names, and Python runs isolated (`-I`), so it can't load one of them as a module.
2. `peelf-index export --mode audit` writes its index to a volume of the container. For a large program it is more than 10 GB.
3. In the same container the index is read once, and everything that the evidence needs goes into one packed file, the recording.
4. The recording and a short result are copied out. The container is removed, and the volume with the index too.

If the worker is killed, its container stays, with an index of maybe 10 to 60 GB. So the job first removes the containers that its
killed workers left on that Docker, with their volumes. Each container in use has a file `appsec-linked-binary-<id>.lock` in
`linked-binary-containers/` of the metadata folder. Its worker holds the lock of that file, and the system ends the lock with the
worker. Only a container whose file isn't locked is removed, and nothing without such a file. If Docker can't remove one, the job
goes on and its next start tries again. What was removed is in `removed_containers` and in the event
`LINKED_BINARY_LEFTOVER_REMOVED`, what couldn't be removed in `LINKED_BINARY_LEFTOVER_KEPT`. To look yourself:
`docker ps -a --filter name=appsec-linked-binary-`.

The index never comes into the run's folder. The conversion needs the functions of the program store and runs later, in
`job_program_reachability`. A change of the conversion doesn't need the binary again.

If the tool ends with exit code 3, its index is finished but has gaps. It is used, and the gap says how many places it names.

The binaries are read one after the other, the largest first.

### `acceptance`

1. Write one row for each binary and one for each file that was left out, with its reason.
2. Record every gap.
3. Publish the summary with the recordings. The status is `SUCCEEDED`, `COMPLETED_WITH_GAPS` or `NOT_APPLICABLE`.

## Dataflow

```mermaid
flowchart LR
  receipt["receipt of the Windows build"] --> choice["choice of the binaries"]
  files["binaries and PDBs of the build"] --> choice
  choice --> container["container: peelf-index, then the recording"]
  container --> recording["recordings"] --> summary["job_linked_binary_index summary"]
  summary --> stores["job_program_reachability"]
  recording --> stores
```

## Set up a host

Build the image on the Windows host, from a ZIP of the tool whose hash you know
([the image](../../containers/tools/peelf-index/README.md)). The script prints three of the settings. Then put this into
`data/local-exclusions.toml` of the host:

```toml
[jobs.job_linked_binary_index.settings]
enabled = true
docker_context = "windows-codeql"
docker_network = "appsec-build-offline"
docker_image = "audit-peelf-index:0123456789ab"
docker_image_id = "sha256:..."
tool_sha256 = "..."
```

The context and the network can be those of the [Windows CodeQL container](codeql-analysis.md#windows-analysis-container).

## Settings

`[jobs.job_linked_binary_index.settings]`

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Whether the job is part of the review. Needs `docker_network`, `docker_image`, `docker_image_id` and `tool_sha256`. |
| `docker_context`, `docker_host` | empty | Where Docker runs Windows containers. Set at most one. |
| `docker_network` | empty | A network of that Docker without internet access. |
| `docker_image`, `docker_image_id` | empty | The image with the tool. Another ID under the same name isn't used. |
| `tool_sha256` | empty | SHA-256 of `peelf-index.exe` in the image. Another file isn't started. |
| `isolation` | `process` | `process` or `hyperv`. |
| `threads` | 6 | Threads of the tool. |
| `memory_mb` | 8192 | Memory limit of the container. An export starts when the host can give programs 6 GB more, because it needs far less than the limit. |
| `memory_wait_seconds` | 3600 | How long the exports of one run wait, together, for that memory. After that, a binary that finds less is not read, and a gap names it. |
| `free_disk_mb` | 61440 | Space that must be free for the index before each export. An export that writes more is ended. |
| `timeout_seconds` | 14400 | Time for the export of one binary. |
| `total_timeout_seconds` | 43200 | Time for all binaries together. When it is over, the running container is ended and no further one is started. |
| `max_binaries` | 0 | Read only that many, the largest ones. 0 is no limit. |
| `binaries` | `[]` | File names to read, `*` allowed, for example `["game*.dll"]`. Empty is all. |

Measured with six threads for a DLL of 212 MB with a PDB of 630 MB: 1.6 GB of memory, 22 GB of index, 37 minutes on a free drive and
88 minutes on a drive that CodeQL used at the same time. Reading the index then took 11 minutes, and the recording has 39 MB. A DLL
of 12.6 MB took 70 seconds and 1.4 GB. The defaults leave room above that. They are no proven limits.

Windows doesn't count its file cache against `memory_mb`: the 1.4 GB index was also written with a limit of 250 MB. If the tool itself
needs more than the limit, Windows refuses the memory, the tool ends, and the outcome is `too_little_memory`.

The host is only checked before an export starts: its memory and page file, without what other programs were promised. The number of
"available" memory isn't used, because it can fall to almost nothing while a large index is open and comes back when the tool ends. An
export was seen to start and finish while that number was about 4 GB. An export that runs is not ended because the host has little left.

The last stages of an export read its large database in many small pieces with one thread, so a busy drive slows them down.
`stderr.log` in the export's folder (`binaries/<number>-<id>/` of the attempt) has the time of each finished stage. If exports run out of time, give them more, or put Docker's data on a drive of its own.

## Result

`linked-binaries.json` has one row for each binary that was tried: its path and SHA-256, those of the PDB, the CodeQL database it
belongs to, version and hash of the tool, exit code, size of the index, time, and the outcome:

| Outcome | Meaning |
|---|---|
| `indexed` | There is a recording. `job_program_reachability` uses it. |
| `wrong_tool` | The tool in the image isn't the one of `tool_sha256`, or its index has another schema than the review can read. |
| `wrong_input` | The files in the container aren't those of the build. |
| `too_little_disk` | The host had less than `free_disk_mb` free, or the export was ended because it wrote more or the disk became full. |
| `too_little_memory` | The host could give programs too little memory at the start, or the export needed more than `memory_mb`. |
| `too_little_time` | The export was ended after `timeout_seconds`, or `total_timeout_seconds` was over. The reason says which. |
| `export_failed` | The tool failed for another reason. |
| `unreadable_index` | The index isn't finished or isn't as the schema says. |
| `container_failed` | The container didn't start or end as it should, or Docker didn't answer. |
| `machine_fault` | The review's own machine had a fault at this binary twice, for example a full disk. |

`left_out` names every file that wasn't tried, with the reason. `removed_containers` has the names of the containers of killed workers
that this start removed.

## Gaps

Each binary without a recording is a gap with its name and reason, and so are files that were left out, except further copies of a
binary that is read. The review goes on, and the program store is built as if that binary had never been read. A call through a pointer
that it could have named stays open, so nothing looks safer than it is.

A full disk or too little memory on the side of the review itself is a fault of the machine, like in every job. The other binaries are
read first, then the step runs once more and reads only what is missing. The same happens if the worker is killed. If the second try
fails too, the recordings of the finished binaries are still used, and each other binary is named: with the outcome `machine_fault`, or in
`left_out` if the job had not read it yet. `progress.json` in the step's folder has what is finished.

## Acceptance

1. **A. Inputs:** Every binary in the summary has the SHA-256 that the build's receipt has for it, and `database` is the database of
   the same receipt.
2. **B. Independent comparison:** Take one binary and compare the number of its functions with another tool, for example the public symbols
   that `llvm-pdbutil` lists. Take a call through a pointer from the source and look it up in the program store.
3. **C. Gaps:** Compare each gap and each entry of `left_out` with the expected gaps of the walk. A main program of the build in
   `left_out` needs an explanation.
4. **D. Baseline:** Record the time, the size of the index and of the recording of each binary, and its counts under `linked_binaries` in the
   summary of `job_program_reachability`. Compare them on the next run of the same build.

## Resume and invalidation

- A run that was frozen without this job can be restarted. While the job is off, its plan is as before. If it's on, the plan shows
  the job as `new in this version`, and it runs only if a job that runs again reads it.
- After a gap, repair the host and name the job with `--rerun-job job_linked_binary_index`. `job_program_reachability` and the jobs
  that read it then run again too.
- All settings can be changed when a run is restarted, also to turn the job on or off.
