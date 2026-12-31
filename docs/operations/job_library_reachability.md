---
title: "Known vulnerabilities in bundled libraries"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_library_reachability"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Known vulnerabilities in bundled libraries

## Purpose

`job_library_reachability` finds the libraries that are really in a native product, looks up their known CVEs and
traces who can reach each vulnerable function. The [design](../architecture/library-reachability.md) explains the
rules. This page explains how to run it and how to read the result.

It builds nothing, runs no target code, asks no model and uses no network.

<!-- generated:begin job=job_library_reachability -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

library_reachability

Job: `job_library_reachability`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L174) |
| `analyse` | `analyse.libraries` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L216) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | current_out | optional | gap |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | current_out | required | reject |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | current_out | required | reject |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | current_out | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `library_reachability_observations` | `acceptance` | `appsec-review/retrieval-index/2` | indexed | `observations` | `query_observations`, `query_precomputed` |
| `library_reachability_summary` | `acceptance` | `appsec-review/library-reachability/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `library_traces` | `acceptance` | `appsec-review/library-trace/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `library_vulnerabilities` | `acceptance` | `appsec-review/library-vulnerability/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_library_reachability/test_consumers.py`<br>`tests/unit/job_library_reachability/test_job.py`<br>`tests/unit/test_library_fix_commits.py`<br>`tests/unit/test_library_reachability.py`<br>`tests/unit/test_library_reachability_evidence.py`<br>`tests/unit/test_library_reachability_fixes.py`<br>`tests/unit/test_library_reachability_rules.py`<br>`tests/unit/test_library_reachability_walk.py`<br>`tests/unit/test_library_reachability_workers.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_threat_model_generation`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_library_reachability"]
  producer0["job_language_build"]
  input0["language_build_receipts"]
  input_schema0["appsec-review/language-build-handoff/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_project_build"]
  input1["project_build_dispatch"]
  input_schema1["appsec-review/project-build-dispatch/3"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_codeql_analysis"]
  input2["codeql_database"]
  input_schema2["appsec-review/codeql-database-dir/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["source_files"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_code_graph_index"]
  input4["code_graph_facts"]
  input_schema4["appsec-review/graph-fact/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_security_tagging"]
  input5["tag_assignments"]
  input_schema5["appsec-review/tag-assignment/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_dependency_intelligence"]
  input6["native_spdx"]
  input_schema6["SPDX-2.3"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_artifact_security_analysis"]
  input7["artifact_security_observations"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  output0["library_reachability_observations"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["library_reachability_summary"]
  output_schema1["appsec-review/library-reachability/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["library_traces"]
  output_schema2["appsec-review/library-trace/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["library_vulnerabilities"]
  output_schema3["appsec-review/library-vulnerability/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Two ways to run it

### In a new review

The job is off by default. Switch it on in `appsec-review.toml` or in a profile before the review starts:

```toml
[jobs.job_library_reachability.settings]
enabled = true
```

It runs after `job_threat_model_generation` and before `job_review_data_indexing`, so the review can query its
results. Switched off, it isn't in the graph.

**Don't switch it on while an older run still needs a restart.** A run frozen without the job restarts as before as
long as the job stays off. With the job on, the restart is refused because the graph differs, and names this job.

### On a finished run

The command runs the same analysis on an existing run. It only reads the run and writes to a separate folder.

```bash
scripts/library-reachability.sh --run <run-id>
scripts/library-reachability.sh --run <run-id> --shipped <folder with the shipped binaries> --environment CR:H
scripts/library-reachability.sh --run <run-id> --declared-entry-points data/local-exclusions.toml
```

```powershell
scripts\library-reachability.ps1 -Run <run-id> -Wsl
scripts\library-reachability.ps1 -Run <run-id> -Shipped <folder> -Environment CR:H,IR:H
```

`-Wsl` runs it where the Linux stack keeps its runs. The result goes to `runs/reports/<run-id>-libraries`, or to
`--output-dir`, which must be empty and outside the run:

| File | Content |
| --- | --- |
| `library-reachability.md` | The report to read |
| `library-reachability.json` | Libraries, linkage, feeds and their dates, gaps, metrics, time per step |
| `vulnerabilities.jsonl` | One row per CVE and copy of a library in a binary |
| `traces.jsonl` | The callers of each vulnerable function, with the kind of every edge |
| `events.jsonl` | One log line per step |

Exit code 0 means the analysis finished, also with gaps. 2 means a wrong argument or input.

## Process

Source: [job](../../src/appsec_review/jobs/job_library_reachability/job.py),
[inputs](../../src/appsec_review/library_reachability/inputs.py),
[analysis](../../src/appsec_review/library_reachability/pipeline.py) and
[observations](../../src/appsec_review/jobs/job_library_reachability/observations.py).

### `analyse`

1. Read the accepted outputs of the run. A missing input doesn't stop the job, but each one is a gap that says what the result
   lacks: build source, binaries, build workspace, source listing, call index, function tags, scanner results or package list. An
   input that is there and holds nothing is no gap, except when no function is tagged as receiving untrusted data.
2. Take the newest snapshot of each vulnerability feed, check it against its receipt and pin it for this run. A feed that
   fails the check isn't used and is a gap.
3. Set the number of workers from `processes`, the free memory and the cores.
4. `inventory`: find the copies of known libraries in the captured build source, and the folders that were compiled but aren't
   in the target.
5. `source_graph` and `binary_graphs`: read the calls from the source and from every binary, or take them from the cache.
6. `input_functions`: collect the functions that receive data from outside, tagged and declared ones.
7. `linkage`: decide which library copy is in which binary, and how it is linked.
8. `harvest`: look up the CVEs of each library version in the feeds.
9. `functions`: find the vulnerable functions of each CVE.
10. `call_trees`: walk back from each vulnerable function to its callers.
11. `score`: give each row its status, its confidence and the reason if it stays unknown.
12. Write the rows, the paths and the summary to the folder of the attempt.

If the analysis fails, the review goes on, and the next step publishes a result without rows that says so.

### `acceptance`

1. Copy the rows and the paths to `library_vulnerabilities` and `library_traces`.
2. Build the index `library_reachability_observations` with one observation per CVE and library version. Its coverage is
   `complete` only if the analysis finished without a gap.
3. Publish the summary and record each gap.
4. End as `SUCCEEDED`, or as `COMPLETED_WITH_GAPS` if there is at least one gap. After a failed analysis the summary has the
   status `degraded`, the gap `analysis_failed` and no metrics.

## Dataflow

```mermaid
flowchart LR
  build["build receipts, binaries and PDBs"] --> analysis["job_library_reachability: analyse"]
  source["captured build source and call graph"] --> analysis
  tags["tagged and declared input functions"] --> analysis
  packages["package list and scanner results"] --> analysis
  feeds["pinned vulnerability feeds"] --> analysis
  analysis <--> cache["cache of call graphs"]
  analysis --> publish["acceptance"]
  publish --> index["observations in the review index"]
  publish --> summary["summary, rows and traces"]
  summary --> reports["reports and OpenVEX"]
```

## Settings

| Setting | Default | Command option | Meaning |
| --- | --- | --- | --- |
| `enabled` | `false` | | Whether the job runs |
| `processes` | `8` | `--processes` | Most workers. Free memory and cores decide how many really run |
| `memory_mib` | `4096` | `--memory-gb` | Memory of all workers together |
| `max_paths` | `5` | | Example paths written per vulnerable function and binary. All paths count for the answer |
| `cache_root` | `data/caches/library-reachability` | `--cache-dir` | Call graphs and other intermediate files, keyed by content |
| `releases_root` | `data/library-releases` | `--releases` | Official library sources as `<library>/<version>/` |
| `[declared_entry_points]` of the review | none | `--declared-entry-points` | [Functions that receive data from outside](job-tuning.md), added to the tagged ones. The command takes a file with that section |
| | | `--program-store` | Whole-program store of the reachability core, if there is one for this product. It can only add input |
| `environment` | `[]` | `--environment` | CVSS 3 environmental metrics of the product, such as `CR:H` |
| | | `--shipped` | Folder with the binaries that ship, and their PDB files if there are any |
| | | `--signatures` | File with more libraries, in the format of `signatures.json` |
| | | `--feeds-root` | Synced feeds; default `data/feeds` |

`processes`, `memory_mib` and `max_paths` can change between a run and its restart. Memory and worker counts never
change the result. `memory_mib` limits the worker count in both ways to run. A binary over 100 MiB counts as 2.5 GiB
while its call graph is built, so with the default such binaries are read one at a time; raise the limit to read more
of them at once.

The cache is shared by all runs and both ways to run. A second pass over the same binaries reads their call graphs
from it. An interrupted pass continues with the binaries that are missing. Delete the folder when no pass is running.

The step `call_trees` first writes the caller lists of each call graph as a `*.callers-*` file next to it, then walks
back from every vulnerable function. A test with invented data (74 binaries, 3.4 million functions, 29 million calls,
234 walks) took 6 minutes with 6 workers on a busy machine. Each worker used up to 330 MiB of its own, and all of them
shared 209 MiB of caller lists.

## Reading the result

| Status | Meaning | What to do |
| --- | --- | --- |
| `reachable_attacker_input` | A path to the vulnerable function passes a function that receives untrusted data. `input_functions` says which kind | Fix first. Check that the bytes really arrive |
| `reachable_input_unproven` | Product code reaches the function; where the data comes from wasn't shown | Follow the example path |
| `reachable_trusted_input` | The only input functions on the paths are declared with the sender `local_user` | Fix it after the rows above. Check that the list is complete |
| `present_reachability_unknown` | The library is there. No path was shown, the CVE names no function, or data is missing | Read the reason; it says what is missing |
| `condition_not_met` | The fault needs a processor, a system or a part of the library that this binary lacks. `condition` has the text and the evidence | Valid for this binary only. Check other builds of the product |
| `version_match_code_absent` | The version matches, but the code that the advisory describes isn't in the compiled source | Confirm by hand. Not a "not affected" |
| `not_present` | The binary has complete symbols and doesn't contain the function | Valid for this binary only |
| `fixed` | The compiled source has the reviewed pattern of the fix | Valid for this copy only |

The report has one line per CVE and library version, highest status first, with the binaries that have this status.
`vulnerabilities.jsonl` has every binary in its own row.

**Why a result is unknown.** `unknown_because` has one of these values, and the report counts them:

| Value | Meaning | What would answer it |
| --- | --- | --- |
| `no_function_known` | Neither the CVE nor its fix gives a function, and no call into the library was found. `function_unknown_because` says why the fix doesn't help | A rule in `code_patterns.json` |
| `no_function_known_but_library_called` | The same, but the product calls the library | Same |
| `only_a_file_named` | The CVE names a source file only | Same |
| `caller_condition_not_found` | Only programs that call a certain function are affected, and it wasn't found | A person or model that reads the callers |
| `no_caller_found` | The function is there; no caller outside the library was found | A look at calls through pointers |
| `only_possible_callers` | A way from product code leads there, but a step on it is only a kept address or an unclear name. `open_steps` names that step | A look at the step. The report lists the steps that hold back most rows |
| `candidate_functions_absent` | The binary has none of the functions that the fix changed. The faulty code may be elsewhere | The fix commit, read by a person |
| `shared_address_only` | Calls only reach an address that several functions share | A build without identical code folding |
| `only_a_string` | The binary has a text of the library, but none of its functions | Symbols of that binary |
| `not_followed` | Calls couldn't be followed | Symbols or source of that binary |
| `in_no_checked_binary` | Compiled, but in no checked binary | Check the binary that it was built for |

Check these in every row:

- `version_state`: `proven` means that the binary itself shows the version. `from_source_copy` means that the build used
  this source copy; the binary doesn't confirm it.

- `vulnerable.functions`: with the basis `fix_commit` they are candidates. `candidate_functions` has the answer for each of
  them. Read the commit in `vulnerable.fix` before you rely on the row. With `all_names_known: false` the binary's symbols
  can't show whether these functions are there.
- `confidence` and `confidence_limits`: a guessed version, a weak edge or a variant that may not ship lowers it.
- `example_path.agreement`: `both` means that binary and source show the same path. `source_only` may be code that
  was compiled out.
- `variant`: which build was looked at. If the recipe links the library only into developer builds, check a shipped
  binary with `--shipped`.

"Attacker input" is a statement about control flow. The final proof is still a person or a test.

## Gaps

A gap never means that the product is safe. The most important ones:

| Gap | Meaning | What helps |
| --- | --- | --- |
| `compiled_folder_not_in_target` | The build compiled a folder that the target copy doesn't have. No source scanner of the run saw it | Add the folder to the target and start a new review |
| `bundled_code_not_identified` | A folder of third-party code has no version and isn't in the table | Add it with `--signatures` |
| `library_version_unknown` | A library was found, its version wasn't | Same |
| `functions_contradict_version` | The binary has a function that this version doesn't have. The version is only a guess | Check that binary |
| `only_part_of_the_library` | Only a few files from the library's folder are in the binary | Check whether it is the library or a binding to it |
| `feed_missing`, `feed_not_verified` | A vulnerability feed is absent or doesn't match its receipt | Sync the feeds |
| `library_not_in_feed` | No CPE product of this name | Check the product name in the table |
| `version_range_not_comparable` | An affected range can't be compared with this version | Decide by hand |
| `no_captured_build_source` | The run has no CodeQL source archive | Binary analysis only |
| `no_binaries`, `no_build_workspace` | The run built nothing | Source analysis only, or `--shipped` |
| `binary_not_analysed`, `binary_too_large`, `pdb_unreadable`, `pdb_does_not_match_binary` | This binary has no usable call graph | Provide the matching PDB; only x86-64 is decoded |
| `fix_commits_missing` | The pinned file of fix commits is absent or doesn't match its hash | Restore it, or run the refresh |
| `declared_input_function_not_found`, `declared_input_function_uncertain` | A declared entry point was found nowhere, or can't be tied to one function. It counts not at all, or only as possible | Correct the entry's path or function |
| `program_store_unusable` | The whole-program store can't be read. The result is the same as without it | Export it again |
| `no_function_tags` | `job_security_tagging` has no accepted output, so it isn't known which functions receive untrusted data | Rerun that job, or declare the entry points |
| `no_input_functions_recorded` | The functions were tagged, and none of them receives untrusted data | Every path stays "input unproven" |
| `no_call_index` | `job_code_graph_index` has no accepted call index. The source call tree lacks the calls that only CodeQL resolves | Rerun that job |
| `no_scanner_results` | `job_artifact_security_analysis` has no accepted output, so CVEs that only the scanner finds are missing | Rerun that job |
| `no_package_list` | `job_dependency_intelligence` has no accepted SPDX document, so it confirms no library or version | Rerun that job |
| `analysis_failed` | The analysis stopped. The job still seals a `degraded` result, without metrics | See the log |

## Telemetry

The pipeline log gets `LIBRARY_STEP_*` for each of the nine steps: `inventory`, `source_graph`, `binary_graphs`, `input_functions`,
`linkage`, `harvest`, `functions`, `call_trees` and `score`. Each event has elapsed time, peak memory, memory of the
largest worker, bytes read, items in and out, and how many results came from the cache. `LIBRARY_REACHABILITY_PUBLISHED`
closes the job. `LIBRARY_CACHE_NOT_WRITABLE` says that the cache folder couldn't be used.

The sealed summary and the [run metrics](metrics.md#known-vulnerabilities-of-bundled-libraries) hold:

| Group | Counts |
| --- | --- |
| `libraries` | Found, found by each source, compiled copies, copies that aren't in the target |
| `versions` | Proven, from the source copy, guessed, weak, unknown |
| `linkage` | Library copies per kind of linkage |
| `cves` | Distinct CVEs, rows, with and without a known function, level of detail, undecided ranges, reported only by a scanner |
| `vulnerable_functions` | Known, and found in a binary |
| `binaries` | Found, analysed, with a PDB, functions, functions disassembled, calls resolved, indirect calls unresolved |
| `fix_commits` | CVEs per state of the pinned fix data |
| `rows_with_functions_from_fix_only` | Rows whose functions come from the fix alone |
| `input_functions` | Functions known to receive data from outside, and how many declared ones were found in source and binaries |
| `function_unknown_reasons` | Rows without a function, per reason |
| `answered_by_program_store` | Rows that the whole-program store decided |
| `source` | Functions and calls read from the captured source |
| `paths` | Traces, traces with a caller in the product, found in binary, in source and in both, written, left out over the limit, ending without a known caller |
| `statuses`, `confidence`, `unknown_reasons` | Rows per value |
| `answered_share` | Share of the rows with an answer other than "unknown". **Watch this one** |

A low `answered_share` with many unresolved indirect calls means that the tables or the symbols are the problem. With
many CVEs without a function, the advisory data is. `unknown_reasons` tells which.

## Where the results appear

- **Review index:** one observation per CVE and library version. Reachable and unknown ones are leads for the
  review; the rest is context. Dependency intelligence can report the same CVE from the version alone. Both leads
  are kept.
- **Final and executive report:** a section with the worst rows first. Risk exceptions don't filter it, because it
  lists CVEs and not findings of the review.
- **[OpenVEX](openvex-export.md):** a traced path with more than low confidence is `affected`. Everything else is
  `under_investigation`. Nothing here ever becomes `not_affected`.

## Refreshing the fix commits

The check reads `src/appsec_review/library_reachability/fix_commits.jsonl`. This command writes it:

```bash
scripts/refresh-library-fix-commits.sh
```

```powershell
scripts\refresh-library-fix-commits.ps1 -Wsl
```

**It goes online, and nothing else in this feature does.** It asks osv.dev by CVE id and clones the public repositories of
the libraries in `signatures.json`. It always asks for every CVE of every supported library and reads no run, so its
requests say nothing about a product. Clones and answers stay in `data/caches/library-fix-commits` (about 1.2 GB), and
`--offline` works from there.

Run it after a feed sync that brought new CVEs, or after adding a library. The metric `fix_commits.not_in_file` counts CVEs
that are newer than the file. Look at the difference to the old file before you commit the new one. A changed file changes
the results, but not the identity of any other job. Don't replace it while a run with this job is active.

Each CVE has a state: `candidates`, `many_functions`, `no_commit_known`, `commit_not_found`, `tests_or_docs_only`,
`outside_functions`, `other_language`, `only_in_a_program`, `too_large` or `no_repository`.

## Adding a library

`src/appsec_review/library_reachability/signatures.json` lists well-known libraries: folder names, version macros,
strings that only this library writes, some of its functions, its file names, its plugins, and the CPE names. `code_patterns.json` holds reviewed rows per CVE that
say which code the advisory describes. `preconditions.json` holds reviewed conditions per CVE: `machine`, `endian`, `os`,
`pointer_bits`, `functions`, of which at least one must be there for the fault to exist, or `called`, of which code outside the
library must call at least one. List the function names of all
releases, or a renamed function looks like a missing part. All are data; no code change is needed. A library that isn't listed is still
found by its folder and macros.

## Acceptance

1. **A. Inputs:** Compare `feeds` in the summary with the feed snapshots pinned for the run, and the number of binaries with the
   build's receipts. A main program of the build that wasn't analysed needs an explanation.
2. **B. Independent comparison:** Take one library copy and read its version in the source or in the strings of the binary. Take one
   reachable row and follow its `example_path` by hand, in the source and in a disassembler. Look up one CVE in the advisory and
   compare the affected versions and functions.
3. **C. Gaps:** Compare the gaps with the expected gaps of the walk. `analysis_failed`, `feed_missing` and
   `compiled_folder_not_in_target` always need a cause.
4. **D. Baseline:** Record `answered_share`, the rows per status and per reason for "unknown", the libraries, the binaries with and
   without a PDB, and the time per step. Compare them on the next run of the same build with the same feeds.

## Resume and invalidation

- A failed job is rerun as a whole. It reads only accepted outputs, and the cache makes the second try short.
- A cached call graph belongs to the hashes of its binary and PDB, that of the source to the hashes of its files. Changed files are
  read again.
- `processes`, `memory_mib` and `max_paths` can change between a run and its restart. The other settings are part of the frozen run.
- Switching the job on for a run that was frozen without it is refused, see [In a new review](#in-a-new-review).
