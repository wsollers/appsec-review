---
title: "Comparing Lean models with their native code"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_correspondence"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Comparing Lean models with their native code

## Purpose

`job_lean_correspondence` measures how far each Lean model from
[`job_lean_model_generation`](job_lean_model_generation.md) can be trusted. It runs the model and the
compiled C or C++ function on the same inputs and compares the results. It publishes one record for
each modeled function. It reads no claims, propositions or results, and decides nothing about a
finding.

It is off by default and needs `job_lean_model_generation` enabled. It publishes `NOT_APPLICABLE`
when no component contract is about the target.

## What a record says

| Level | Meaning |
| --- | --- |
| `tested` | Every compared input agreed, and the comparison noticed every deliberately wrong model that behaved differently. |
| `none` | One input disagreed, a wrong model went unnoticed, the function cannot be compared, or the comparison did not finish. `reason` says which. |

This job never reports `bounded` or `proven`. A `tested` record is evidence and not a proof: it covers
the inputs that were tried. Its lists of unnoticed and never exercised wrong models show how strong
that evidence is.

`unfinished` is true when the comparison did not run to its end: it failed, the time ran out, or it
could not start. Such a record says nothing about the function, and the next round compares it again.

### What is compared

- **How the function ends:** a return with its value, an error, a stop of the program, or an exception
  with its type and, where the type has one, its text.
- **Memory** that the caller can still reach through the arguments, the result and global data.
- **What the function leaves behind:** heap storage that it allocated and that nothing reaches any more,
  and how many exceptions are still being handled. A handler that never ends, or a model that forgets to
  free something, is visible only here.

The last part is left out when the model calls outside functions, when the function makes more than 4,096
allocations, or when the function ends with an exception whose destructor is the project's own.

### Which build is compared

The native side is an unoptimized test build and never the shipped program. Both sides come from the same
source and the same compiler arguments, those of the project's own build. If these optimize, `-O0` is added
after them, for the model and for the native side. The comparison then adds:

- AddressSanitizer and UndefinedBehaviorSanitizer in one build, and MemorySanitizer in a second one.
- `-D__always_inline__=__unused__`, which gives functions of the C++ library code of their own when the
  library asks for them to be compiled into their callers only.
- In the MemorySanitizer build, a changed setting of the C++ library that compiles `std::string` into the
  program, so that uninitialized reads inside it are seen.

`native_build` in each record holds the compiler, all arguments, the image and the hash of the
AddressSanitizer binary. A `tested` record therefore says that the model does what the unoptimized code
does. That an optimized program does the same is the separate assumption `model:front-end-ir`, and this job
does not test it.

Where C and C++ fix only the sign of a result, or only whether it is zero, as for `memcmp` and `isdigit`,
the model allows every such value. The model runs with -1, 0 or 1, and the native functions are made to
return the same.

## What is kept from an earlier round

`previous_rounds` in the settings of `job_lean_model_generation` names the saved round of each contract.
A record is kept unchanged, with the same hash, while its function, its model, the contract entries it
depends on, the Lean toolchain, the compiler, the image and the three comparison settings are the same.
Anything else is compared again, and the new record has a new identity. A later job then has to decide
again everything that used the old one.

`correspondence-round-items.json` lists what happened to every record and why. The transcript behind a
kept record stays with the run that made it.

The saved round holds claim IDs and earlier outcomes for other jobs. This job loads only the contract,
the inventory and the correspondence records, and does not check the rest of the round.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `total_seconds` | Time for all comparisons of the run, split over the components. The smallest component goes first, and time it does not use passes on to the larger ones. Nothing new starts after it. Preparing a component and comparing a group are not interrupted, so the job can take longer by one of them, which is several minutes on a busy host. |
| `group_size` | How many functions of one source file are compared together. A smaller group loses less time when a function fails. |
| `cases` | Inputs for each function. |
| `seed` | Start value of the input generator. |
| `controls` | The most wrong models tried for each function. |

Changing `cases`, `seed` or `controls` makes every earlier record out of date. The Lean image and its
limits come from the settings of `job_lean_model_generation`. The compiled functions that an assumption
describes instead of a model come from `boundary_functions` in the manifest, so both jobs always use the
same ones.

### Time and size to expect

On Smoke C++, with the default settings and 2 CPUs, comparing took about 10 to 20 seconds for each
function and wrote about 80 KiB of transcripts and receipts. The 103 modeled functions of `smoke-core`,
`smoke-udp` and `smoke-app` took about 30 minutes, well within the default `total_seconds`. While other
work kept the host busy, a function took 40 to 55 seconds, so allow for that when lowering the limit. A
round in which nothing changed took 10 seconds for the first two, started no container and wrote no transcript.

## When something fails

| Gap | Cause | What to do |
| --- | --- | --- |
| `PRODUCER_FAILED` | The comparison of one function failed, also when it was tried alone. | Read the reason and the receipts. The next round tries again. |
| `TRUNCATED` | Functions were not reached in time. The functions the contract names go first. | Raise `total_seconds`, or run another round. |
| `PRODUCER_BLOCKED` | No comparison could start for a component, for example because an image is missing or another Lean version made the models. | Fix the cause and rerun the job. |
| `PROVENANCE_UNAVAILABLE` | The model that would be tested is not the one the manifest names. | Rerun `job_lean_model_generation`. |
| `PRODUCER_REPORTED_GAP` | The library cannot compare some functions, or a part of the evidence is missing, such as the memory sanitizer build. | Each record says why. |
| `INPUT_UNAVAILABLE` | The inputs or the earlier round of one component could not be read. | Fix the named input. The other components are not affected. |

A disagreement is a result and not a gap. It can be a fault of the model or of the comparison, so the
reason gives one example, and the transcript lists every input that disagreed. A `tested` record can
also rest on few inputs when the rest could not be judged: compare `compared` with `inconclusive`.

The job fails only when contracts exist and none of them could be handled.

The native code is built in the image the models were made from. That image is named by the saved
capture and checked by its ID. When image signing is `required`, that image needs a signature too.

## Published files

| Artifact | Files |
| --- | --- |
| `lean_function_correspondence` | `<component>/<hash of the function ID>.json` |
| `lean_correspondence_round_items` | `<component>/correspondence-round-items.json` |
| `lean_correspondence_tool_io` | `<component>/transcripts/<transcript hash>.jsonl`, `<component>/receipts/`, and `<component>/notes.json` |

The transcript hash is the one the record names.

<!-- generated:begin job=job_lean_correspondence -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Compare generated Lean models with their native code and keep the records that still hold.

Job: `job_lean_correspondence`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `compare` | `compare.function_correspondence` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_correspondence/job.py#L180) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_generation_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_correspondence_round_items` | `publish` | `appsec-review/lean-correspondence-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_correspondence_tool_io` | `state` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_function_correspondence` | `publish` | `appsec-review/lean-function-correspondence/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_correspondence/test_comparing.py`<br>`tests/unit/job_lean_correspondence/test_contract.py`<br>`tests/unit/job_lean_correspondence/test_correspond.py`<br>`tests/unit/job_lean_correspondence/test_job.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_model_generation`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_correspondence"]
  producer0["job_lean_model_generation"]
  input0["lean_component_contract"]
  input_schema0["appsec-review/lean-component-contract/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_model_generation"]
  input1["lean_snapshot_inventory"]
  input_schema1["appsec-review/lean-snapshot-inventory/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_model_generation"]
  input2["lean_model_manifest"]
  input_schema2["appsec-review/lean-model-manifest/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_model_generation"]
  input3["lean_model_generation_tool_io"]
  input_schema3["appsec-review/container-execution/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  output0["lean_correspondence_round_items"]
  output_schema0["appsec-review/lean-correspondence-round-items/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_correspondence_tool_io"]
  output_schema1["appsec-review/container-execution/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_function_correspondence"]
  output_schema2["appsec-review/lean-function-correspondence/1"]
  job --> output2
  output2 -. schema .-> output_schema2
```

<!-- generated:end -->
