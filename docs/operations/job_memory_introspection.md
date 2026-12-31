---
title: "memory_introspection"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_memory_introspection"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# memory_introspection

## Purpose

Map what a C or C++ target does to memory, and find the allocators it wrote itself. For a line of
source, the records say which memory operation happens there, what each argument is for, which project
functions lie between that call and the standard library, and which allocator the memory comes from.

The job makes no model calls and runs no code of the target. Its records are facts about the code, not
findings. They are meant as the starting point for a proof about one memory finding: the exact
operation, its arguments and the lifetime rule of the memory. No job reads them yet; that is part of
[T-5327](../TODO.md#t-5327-complete-memory-introspection-after-its-first-runs).

A project allocator is recognised by what its code does, never by its name. Names count only for
functions whose behaviour a standard or platform header fixes.

<!-- generated:begin job=job_memory_introspection -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

memory_introspection

Job: `job_memory_introspection`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_memory_introspection/job.py#L311) |
| `analyze` | `analyze.join_routes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_memory_introspection/job.py#L294) |
| `evidence` | `evidence.compile_missing_ir` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_memory_introspection/job.py#L276) |
| `evidence` | `evidence.scan_sources` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_memory_introspection/job.py#L288) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_memory_introspection/job.py#L268) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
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
| `memory_allocators` | `analyze` | `appsec-review/memory-allocator/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `memory_coverage` | `analyze` | `appsec-review/memory-coverage/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `memory_disagreements` | `analyze` | `appsec-review/memory-disagreement/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `memory_operations` | `analyze` | `appsec-review/memory-operation/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `memory_summary` | `acceptance` | `appsec-review/memory-summary/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `memory_tool_io` | `evidence` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `memory_wrappers` | `analyze` | `appsec-review/memory-wrapper/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_memory_introspection/test_handlers.py`<br>`tests/unit/memory_introspection/test_allocators.py`<br>`tests/unit/memory_introspection/test_lookup.py`<br>`tests/unit/memory_introspection/test_object_code.py`<br>`tests/unit/memory_introspection/test_operations.py`<br>`tests/unit/memory_introspection/test_source_scan.py`<br>`tests/unit/memory_introspection/test_vocabulary.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_memory_introspection"]
  producer0["job_cpp_compiled_analysis"]
  input0["cpp_build_graph"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_cpp_compiled_analysis"]
  input1["clang_ast"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_cpp_compiled_analysis"]
  input2["llvm_ir"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_cpp_compiled_analysis"]
  input3["infer_observations"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_cpp_compiled_analysis"]
  input4["binary_symbols"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_cpp_compiled_analysis"]
  input5["cpp_blocked_branches"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_cpp_compiled_analysis"]
  input6["cpp_plan_and_summary"]
  input_schema6["appsec-review/cpp-compiled-analysis/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_cpp_compiled_analysis"]
  input7["cpp_case_material"]
  input_schema7["application/octet-stream"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_evidence_collection"]
  input8["static_tool_observations"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_evidence_collection"]
  input9["static_tool_evidence"]
  input_schema9["appsec-review/static-tool-evidence/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_evidence_collection"]
  input10["static_tool_io"]
  input_schema10["appsec-review/container-execution/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["target_artifact_inputs"]
  input_schema11["appsec-review/target-artifact-intake/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_catalog"]
  input12["source_files"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_target_catalog"]
  input13["declaration_symbols"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_target_catalog"]
  input14["components"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_target_catalog"]
  input15["target_documents"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_target_catalog"]
  input16["build_units"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_target_catalog"]
  input17["catalog_documents"]
  input_schema17["appsec-review/target-catalog/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  output0["memory_allocators"]
  output_schema0["appsec-review/memory-allocator/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["memory_coverage"]
  output_schema1["appsec-review/memory-coverage/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["memory_disagreements"]
  output_schema2["appsec-review/memory-disagreement/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["memory_operations"]
  output_schema3["appsec-review/memory-operation/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["memory_summary"]
  output_schema4["appsec-review/memory-summary/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["memory_tool_io"]
  output_schema5["application/octet-stream"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["memory_wrappers"]
  output_schema6["appsec-review/memory-wrapper/1"]
  job --> output6
  output6 -. schema .-> output_schema6
```

<!-- generated:end -->

## Switching it on and off

The job is off by default. To switch it on, set this in `appsec-review.toml` before the run starts:

```toml
[jobs.job_memory_introspection.settings]
enabled = true
```

When it is off, the job isn't part of the run, and nothing reports its absence. A run keeps the
configuration it started with.

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Whether the job is part of the run |
| `compile_workers` | `2` | Compiler containers at the same time |
| `compile_batch_units` | `40` | Compile commands one container takes |
| `scan_workers` | `2` | Files the source reader reads at the same time |
| `scan_seconds_per_file` | `90` | Time for one file in the source reader |
| `scan_max_file_bytes` | `6000000` | Largest file the source reader reads |
| `scan_worker_memory_bytes` | `419430400` | Memory of one reader process |
| `read_workers` | `8` | Processes that read compiler IR and object files |

No setting drops input silently. A file over a limit is a named gap.

### Load on the machine

| Target | Time | Highest memory use |
| --- | --- | --- |
| Smoke C++ (94 files) | about 1 minute | 1.3 GB |
| DDNet 20.2.1 (747 files) | about 5.5 minutes | 7.9 GB |

Both were measured with `compile_workers = 1` and `read_workers = 4`. The memory is that of the job and
its containers together, and most of it is file cache; the job's own processes needed 1.4 GB at most.

To keep the job within a fixed limit, lower those two settings and start it in a limited group, for
example with `systemd-run --user --scope -p MemoryMax=7G -p MemorySwapMax=0`. The containers don't
belong to that group. Add their own limits, which `containers/catalog.toml` sets, to get the total.

## How it looks at the code

The job asks the same question in several independent ways and joins the answers by source position.

| Evidence | What it sees | What it can't see |
| --- | --- | --- |
| Compiler IR, unoptimized (`compiled`) | What the code does after macros, templates and overloads are resolved | Files the build doesn't compile |
| Source text (`source`) | Every C and C++ file, compiled or not | Types, macro bodies and which overload is called |
| Machine code of the real build (`object_code`) | Calls that are left in the object files the build kept | Calls the compiler replaced or removed |
| Names (`name`) | Standard and platform functions | Everything the project wrote itself |

Every record names the evidence it rests on, and says how far that evidence agrees: `agreed`,
`compiled_only`, `source_only`, `object_only` or `disagree`. Where two sources answer differently, both answers
stand in `memory_disagreements`.

The records speak of operations, arguments and lifetimes, not of Clang. Evidence from another compiler
needs a new reader, not a new format. Today only the Clang side exists.

## Read the result

| Dataset | One row is |
| --- | --- |
| `memory_operations` | One operation at one place in the source |
| `memory_wrappers` | One project function that passes its arguments on to an operation |
| `memory_allocators` | One allocator of the project |
| `memory_disagreements` | One place or allocator on which the evidence differs |
| `memory_coverage` | One file, with its functions and the evidence that covers each |
| `memory_summary` | The whole job: counts, compiled files with their hashes, and all gaps |

An **operation** is `allocate`, `resize`, `release`, `release_all`, `copy`, `move`, `fill`, `compare`,
`string` or `format`. Its `roles` name the arguments: `destination`, `source`, `size`, `count`,
`capacity`, `released`, `left`, `right`, `result` and `allocator`. `chain` lists the calls down to the
standard function in `underlying`. `written` tells whether a person wrote the call, a macro did, or the
compiler added it.

`tag` is the tag that the review's subjects use for such an operation. Fills and comparisons have none
today. They are still recorded, and `tag_note` says so.

An **allocator** has a `kind`, the functions that allocate and release, the storage behind it, and
`lifetime_ends`: everything that ends the life of memory it handed out.

| Kind | What it does | What ends the lifetime |
| --- | --- | --- |
| `heap_wrapper` | Returns memory from a standard allocation function | individual release |
| `class_heap` | Class-level `operator new` over a standard function | individual release |
| `fixed_pool` | Hands out an element of a fixed array and marks it used | individual release, slot reuse |
| `slot_counter` | Fills a fixed array in order | release of everything, slot reuse |
| `arena` | Moves a stored cursor forward by the requested size | release of everything |
| `stack` | An arena whose cursor can also move back | going back to a mark, release of everything |
| `ring` | A cursor that starts again at the front of its storage | overwriting after the wrap |
| `rotating_buffer` | Static buffers used in turn | overwriting after the wrap |
| `static_buffer` | One static buffer | the next call |
| `free_list` | Takes the head of a linked list of free blocks | individual release, slot reuse |
| `free_stack` | Takes the last entry of an array of free blocks | individual release, slot reuse |
| `block_heap` | Searches blocks for one that is free and large enough | individual release, slot reuse |
| `growable_arena` | A range inside an array that grows | growth of the array, release of everything |
| `growable_slot` | An element inside a container that grows | growth of the container, release of everything |
| `recycler` | Reuses a block it kept, or allocates a new one | individual release, slot reuse |

The table gives the usual rule of a kind. The record of an allocator lists what was found in its code.

`status` says how sure the job is:

- **`confirmed`:** compiled code shows the behaviour.
- **`candidate`:** only the source text shows it.
- **`disputed`:** the source text looks like an allocator, but the compiled code of the function doesn't
  do that. `doubts` gives the reason.

To look up one finding, use `MemoryLookup` in
[`memory_introspection/lookup.py`](../../src/appsec_review/memory_introspection/lookup.py). Its `at`
method takes a path and a line. The answer is `found`, `nothing_found` or `not_covered`. The last two
aren't the same: `not_covered` means that the job couldn't have seen an operation there.

## Known limits

- **Slot numbers.** An allocator that hands out a slot number instead of a pointer is found, but the
  calls that take and return its slots aren't recorded as operations. The gap
  `memory_slot_number_uses_not_followed` names these allocators.
- **Out parameters.** An allocator that returns its memory through an argument is found only in part.
  In DDNet the job misses the one in its Vulkan code, and records a disagreement there.
- **Calls through pointers.** A call whose target can't be determined is a gap, not a guess.
- **Other platforms.** Code that this build doesn't compile has source evidence only, so its allocators
  stay candidates.

These are listed in [T-5327](../TODO.md#t-5327-complete-memory-introspection-after-its-first-runs) where work is left.

## Process

Source: [handlers](../../src/appsec_review/jobs/job_memory_introspection/job.py),
[evidence](../../src/appsec_review/jobs/job_memory_introspection/evidence.py) and
[analysis](../../src/appsec_review/memory_introspection/analysis.py).

### `load`

`load.accepted_inputs` reads the accepted target catalogue and the accepted C and C++ build.

1. Take the C and C++ files that are in scope, and tell project code from vendored code by the
   catalogue's answer.
2. Take the build scopes with their compile commands. A target without an accepted build goes on with
   source evidence only.
3. Refuse to continue when the catalogue or the build comes from another version of the target.

### `evidence`

`evidence.compile_missing_ir` and `evidence.scan_sources` run side by side.

1. Use the compiler IR that `job_cpp_compiled_analysis` published. Compile every other accepted command
   to unoptimized IR in `tool-native-cpp`.
2. Read every C and C++ file as text in `tool-tree-sitter`. Each file has its own process with a
   memory and a time limit, so a bad file costs only itself.
3. Keep the IR, the source facts and the container receipts in `memory_tool_io`.

### `analyze`

`analyze.join_routes` works on one program at a time. Programs are kept apart because joining unrelated ones
would connect functions that never meet.

1. Read the IR, the source facts and the object files that the build kept.
2. Work out for each function what it does with memory, and pass that on to its callers until nothing
   changes. This finds wrappers of any depth.
3. Recognise allocators by behaviour, together with their releases, their storage and their lifetime.
4. Join the evidence by source position, write the disagreements and list the gaps.
5. Merge the programs. A record that several programs share stands once.

### `acceptance`

`acceptance.publish_handoff` closes the attempt.

1. Check the written files against their hashes.
2. Write one gap record per gap, and the summary with counts, upstream identities and compiled files.
3. A target without C or C++ is `NOT_APPLICABLE`.

## Dataflow

```mermaid
flowchart LR
  cat["job_target_catalog / source_files"] --> load["job_memory_introspection / load.accepted_inputs"]
  cpp["job_cpp_compiled_analysis / IR, compile commands, object files"] --> load
  load --> ir["evidence.compile_missing_ir: tool-native-cpp"]
  load --> scan["evidence.scan_sources: tool-tree-sitter"]
  ir --> join["analyze.join_routes"]
  scan --> join
  cpp -. "published IR and object files" .-> join
  join --> ops["out/memory_operations, memory_wrappers, memory_allocators"]
  join --> dis["out/memory_disagreements, memory_coverage"]
  ops --> acc["acceptance.publish_handoff"]
  dis --> acc
  acc --> sum["out/memory_summary"]
  acc -. "missing evidence" .-> gaps["gaps.jsonl"]
```

## Gaps

Missing evidence is always a gap, never an answer such as "no allocator here". `gaps.jsonl` has one
record per gap. The summary has the same gaps with their files and places.

| Gap | Meaning |
| --- | --- |
| `memory_build_unavailable` | A build has no accepted result |
| `memory_compiled_route_missing`, `memory_source_route_missing`, `memory_object_code_route_missing` | A program has no evidence of this sort at all |
| `memory_generated_source_left_out` | The build wrote and compiled files that have no accepted compile command |
| `memory_file_without_compiled_evidence`, `memory_header_without_compiled_evidence`, `memory_function_without_compiled_evidence` | The build doesn't compile it or doesn't use it, or its compilation failed |
| `memory_file_compiled_in_part` | One of the compile commands of a file failed |
| `memory_source_file_not_read`, `memory_source_file_partly_read` | The source reader failed on a file, or on a part of it |
| `memory_source_name_ambiguous` | Several functions share a name, and the text doesn't tell which one is called |
| `memory_compiled_body_not_read`, `memory_object_file_not_read` | A function's IR or an object file couldn't be read |
| `memory_compiled_construct_unsupported` | The IR uses something the reader doesn't know |
| `memory_wrapper_chain_cut_short`, `memory_analysis_not_settled` | The analysis stopped at a limit |
| `memory_allocator_undecided` | A function is named like an allocator, but its code doesn't show what kind it is |
| `memory_slot_number_uses_not_followed` | Allocators hand out slot numbers, and their uses aren't recorded |
| `memory_indirect_call_unresolved` | A call through a pointer has no known target |
| `memory_class_name_shared` | Several classes share a name, so their allocators can't be told apart |
| `memory_operation_arguments_unknown` | An operation is certain, but not what its arguments are |

A run normally ends as `COMPLETED_WITH_GAPS`, because hardly any build compiles every file of its
target. The walk must separately approve any expected coverage loss.

## Acceptance

1. **A. Inputs:** The upstream hashes in `memory_summary` are those of the accepted catalogue and build. The
   number of files and compile commands matches theirs.
2. **B. Independent comparison:** Read a random sample of operations and all allocators against the
   source. Compare the calls in the build's object files, for example with `llvm-objdump`, with the
   operations recorded for those files.
3. **C. Gaps:** Every file without compiled or source evidence is named in a gap and in
   `memory_coverage`. Compare the codes with the walk's approved list.
4. **D. Baseline:** Record the hash of each dataset. The job is deterministic, so the same inputs and
   tools give the same records.

## Resume and invalidation

A resumed run reuses the job when its inputs, settings and tools are unchanged. The two scripts that run
inside the containers count as inputs, so changing one of them makes the job run again. A failed
attempt starts over as a whole. Restarting from this job leaves the build and the catalogue as they
are. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md) and [job-local operational tuning](job-tuning.md).
