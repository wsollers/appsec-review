---
title: "lean_statement_check"
kind: "operations"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_lean_statement_check"]
last reconciled: "5c9ed7fb2b00d37d161e309252a99b0868c28035"
---

# lean_statement_check

This page contains the generated contract; the authored process and acceptance description are tracked by [T-130](../TODO.md).

<!-- generated:begin job=job_lean_statement_check -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Ask an independent model whether each frozen Lean statement matches its finding and whether the source supports each assumption.

Job: `job_lean_statement_check`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `check` | `check.statement_questions` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_statement_check/job.py#L231) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_lean_claim_intake` | `lean_claim_set` | `appsec-review/lean-claim-set/1` | current_out | required | reject |
| `job_lean_proposition_freeze` | `lean_frozen_proposition` | `appsec-review/lean-frozen-proposition/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_component_contract` | `appsec-review/lean-component-contract/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_model_manifest` | `appsec-review/lean-model-manifest/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_statement_check` | `check` | `appsec-review/lean-statement-check/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_statement_check_request` | `check` | `appsec-review/lean-statement-check-request/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_statement_check_response` | `check` | `appsec-review/statement-check-response/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_statement_check_round_items` | `check` | `appsec-review/lean-statement-check-round-items/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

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
      "model": "claude-sonnet-5-5",
      "provider": "claude-cli",
      "reasoning": "high",
      "timeout_seconds": 360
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

- Role: [lean_statement_checker](../generated/guidance.md#roles-lean_statement_checker).
- Task prompt: `check_lean_statement`.
- Runtime skill: [lean-statement-check](../generated/guidance.md#runtime_skills-lean-statement-check).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_statement_check/test_answers.py`<br>`tests/unit/job_lean_statement_check/test_command.py`<br>`tests/unit/job_lean_statement_check/test_contract.py`<br>`tests/unit/job_lean_statement_check/test_job.py`<br>`tests/unit/job_lean_statement_check/test_questions.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_lean_proposition_freeze`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_statement_check"]
  producer0["job_lean_claim_intake"]
  input0["lean_claim_set"]
  input_schema0["appsec-review/lean-claim-set/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_proposition_freeze"]
  input1["lean_frozen_proposition"]
  input_schema1["appsec-review/lean-frozen-proposition/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_model_generation"]
  input2["lean_component_contract"]
  input_schema2["appsec-review/lean-component-contract/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_model_generation"]
  input3["lean_model_manifest"]
  input_schema3["appsec-review/lean-model-manifest/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_lean_model_generation"]
  input4["lean_snapshot_inventory"]
  input_schema4["appsec-review/lean-snapshot-inventory/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  output0["lean_statement_check"]
  output_schema0["appsec-review/lean-statement-check/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_statement_check_request"]
  output_schema1["appsec-review/lean-statement-check-request/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_statement_check_response"]
  output_schema2["appsec-review/statement-check-response/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_statement_check_round_items"]
  output_schema3["appsec-review/lean-statement-check-round-items/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->
