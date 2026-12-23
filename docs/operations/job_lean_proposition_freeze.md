---
title: "Freezing a Lean statement for each finding"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_lean_proposition_freeze"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Freezing a Lean statement for each finding

## Purpose

`job_lean_proposition_freeze` decides what will be proved or disproved about each finding, before
anything looks for a proof or a counterexample. A model chooses the kind of statement, the function
and the expressions. Code turns that choice into Lean, the Lean container checks that it compiles,
and the job stores it under its hash. The job never searches for a proof.

It is off by default. It publishes `NOT_APPLICABLE` when `job_lean_model_generation` published no
component contract.

Every claim ends in exactly one of two ways:

- a frozen statement; or
- an `undecided` result with its reason. This includes findings with no suitable kind of statement,
  code that is not in the model, and statements Lean rejects.

A statement from an earlier round is kept unchanged when nothing it depends on has changed.

## What the model sees

The model gets the finding's own text, the contract, the function models and the source lines. It
does not get the scanner's severity, whether an alert was dismissed, or any earlier decision about
the finding. The later job that checks the statement must use a different model.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `workers` | Claims worked on at the same time. Lean still compiles one container at a time. |
| `max_statement_tries` | Usable answers allowed for one claim. A new try follows a refusal the model can fix, or a Lean error. |
| `max_excerpt_lines` | Source lines shown for one claim. |
| `models.default` | Model that chooses the statement, with its limits. |
| `retry` | Attempts when the model call fails or its answer is unusable. |
| `tool_id`, `memory`, `memory_swap`, `lean_*` | Lean container and its limits, the same as `job_lean_formalization`. |

Earlier rounds come from `previous_rounds` of
[`job_lean_model_generation`](job_lean_model_generation.md).

## Published files

Match records by the claim inside them. File names are hashes.

| Artifact | Files |
| --- | --- |
| `lean_frozen_proposition` | `<record hash>.json`, one for each claim with a statement |
| `lean_unfrozen_result` | `<record hash>.json`, one undecided result for each other claim |
| `lean_freeze_round_items` | `lean-freeze-round-items.json`: every claim with its tries, time and model use |
| `lean_proposition_freeze_tool_io` | Model requests and answers, compiled sources and container receipts |

The later job that checks statements must not read the last two. They show how the statement was
chosen, and its check has to be independent.

<!-- generated:begin job=job_lean_proposition_freeze -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Freeze one Lean statement for each claim, or record why there is none, before any proof search.

Job: `job_lean_proposition_freeze`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `publish` | `publish.statements` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_proposition_freeze/job.py#L183) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_claim_intake` | `lean_claim_set` | `appsec-review/lean-claim-set/1` | current_out | required | reject |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_package` | `appsec-review/lean-source/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_freeze_round_items` | `publish` | `appsec-review/lean-freeze-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_frozen_proposition` | `publish` | `appsec-review/lean-frozen-proposition/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_proposition_freeze_tool_io` | `state` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_unfrozen_result` | `publish` | `appsec-review/lean-determination-result/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "models": {
    "default": {
      "max_input_tokens": 128000,
      "max_output_tokens": 16384,
      "max_queries": 0,
      "max_turns": 2,
      "model": "claude-sonnet-4-6",
      "provider": "claude-cli",
      "reasoning": "high",
      "thinking_min_output_tokens": 2048,
      "timeout_seconds": 240
    }
  },
  "retry": {
    "max_attempts": 3,
    "retry_on_invalid_output": true,
    "retry_on_provider_error": true,
    "retry_on_timeout": true
  }
}
```

- Role: [lean_statement_author](../generated/guidance.md#roles-lean_statement_author).
- Task prompt: `choose_lean_statement`.
- Runtime skill: [lean-statement-choice](../generated/guidance.md#runtime_skills-lean-statement-choice).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_proposition_freeze/test_contract.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_claim_intake`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_proposition_freeze"]
  producer0["job_lean_claim_intake"]
  input0["lean_claim_set"]
  input_schema0["appsec-review/lean-claim-set/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_model_generation"]
  input1["lean_component_contract"]
  input_schema1["appsec-review/lean-component-contract/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_model_generation"]
  input2["lean_snapshot_inventory"]
  input_schema2["appsec-review/lean-snapshot-inventory/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_model_generation"]
  input3["lean_model_manifest"]
  input_schema3["appsec-review/lean-model-manifest/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_lean_model_generation"]
  input4["lean_model_package"]
  input_schema4["appsec-review/lean-source/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  output0["lean_freeze_round_items"]
  output_schema0["appsec-review/lean-freeze-round-items/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_frozen_proposition"]
  output_schema1["appsec-review/lean-frozen-proposition/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_proposition_freeze_tool_io"]
  output_schema2["appsec-review/container-execution/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_unfrozen_result"]
  output_schema3["appsec-review/lean-determination-result/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->
