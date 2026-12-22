---
title: "Generating Lean models from compiled C and C++"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_model_generation"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Generating Lean models from compiled C and C++

## Purpose

`job_lean_model_generation` turns the functions a component contract names into Lean models, so
that later jobs can prove or disprove statements about them. It is off by default. It publishes
`NOT_APPLICABLE` when no contract in `contracts_dir` is about the target.

The registered job currently has only its artifacts and settings. With a contract present it
fails instead of publishing an empty model.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `contracts_dir` | Folder of component contracts, inside the repository. |
| `target` | Target name the contracts use, when it differs from the run's own target name. |
| `previous_rounds` | One entry for each contract with an earlier round: `contract_id`, `path` and the SHA-256 of its `bundle.json`. |
| `tool_id`, `memory`, `memory_swap`, `lean_*` | Lean container and its limits, the same as `job_lean_formalization`. |

## Published files

A build profile or component gets its own folder. Read the `id` inside a document, not the
folder name.

| Artifact | Files |
| --- | --- |
| `lean_component_contract` | `<component>/component-contract.json` |
| `lean_snapshot_inventory` | `<build profile>/snapshot-inventory.json` |
| `lean_source_regions` | `<build profile>/source-regions.json` |
| `lean_model_manifest` | `<component>/model-manifest.json` |
| `lean_model_package` | `<component>/**/*.lean` |
| `lean_model_source_map` | `<component>/model-source-map.json` |
| `lean_model_round_items` | `<component>/model-round-items.json` |
| `lean_model_generation_tool_io` | Compiler output, compiled Lean modules and receipts |

<!-- generated:begin job=job_lean_model_generation -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Generate Lean models from compiled C and C++ for contracted components and keep what did not change.

Job: `job_lean_model_generation`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `generate` | `generate.component_models` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_model_generation/job.py#L48) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_component_contract` | `publish` | `appsec-review/lean-component-contract/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_generation_tool_io` | `state` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_manifest` | `publish` | `appsec-review/lean-model-manifest/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_package` | `publish` | `appsec-review/lean-source/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_round_items` | `publish` | `appsec-review/lean-model-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_model_source_map` | `publish` | `appsec-review/lean-model-source-map/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_snapshot_inventory` | `publish` | `appsec-review/lean-snapshot-inventory/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_source_regions` | `publish` | `appsec-review/lean-source-regions/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_model_generation/test_contract.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_model_generation"]
  producer0["job_review_intake"]
  input0["review_intake"]
  input_schema0["appsec-review/review-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_cpp_compiled_analysis"]
  input1["cpp_plan_and_summary"]
  input_schema1["appsec-review/cpp-compiled-analysis/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_cpp_compiled_analysis"]
  input2["cpp_case_material"]
  input_schema2["application/octet-stream"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  output0["lean_component_contract"]
  output_schema0["appsec-review/lean-component-contract/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_model_generation_tool_io"]
  output_schema1["appsec-review/container-execution/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_model_manifest"]
  output_schema2["appsec-review/lean-model-manifest/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_model_package"]
  output_schema3["appsec-review/lean-source/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["lean_model_round_items"]
  output_schema4["appsec-review/lean-model-round-items/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["lean_model_source_map"]
  output_schema5["appsec-review/lean-model-source-map/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["lean_snapshot_inventory"]
  output_schema6["appsec-review/lean-snapshot-inventory/1"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["lean_source_regions"]
  output_schema7["appsec-review/lean-source-regions/1"]
  job --> output7
  output7 -. schema .-> output_schema7
```

<!-- generated:end -->
