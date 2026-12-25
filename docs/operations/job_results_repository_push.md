---
title: "results_repository_push"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_results_repository_push"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# results_repository_push

## Purpose

`job_results_repository_push` is an opt-in terminal export job (`enabled = false` in the default
recipe) that publishes verified run reports, dossiers, SARIF, OpenVEX, and configuration provenance
from a completed review into a dedicated private results repository under the authorized personal
EMU account (`william-sollers_xbox/<repo>`). Any other repository owner or organization is refused
both at configuration load and at execution time.

<!-- generated:begin job=job_results_repository_push -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

results_repository_push

Job: `job_results_repository_push`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `publish` | `publish.push_results` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_results_repository_push/job.py#L374) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_final_publication_gate` | `publication_gate_decisions` | `appsec-review/final-publication-gate/2` | current_out | required | reject |
| `job_final_report_publication` | `final_report_publications` | `appsec-review/final-report/4` | current_out | required | reject |
| `job_final_report_publication` | `final_report_sarif` | `application/sarif+json;version=2.1.0` | current_out | optional | gap |
| `job_final_report_publication` | `final_report_sarif_accounting` | `appsec-review/sarif-export-result/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `results_repository_push_receipt` | `publish` | `appsec-review/results-repository-push/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_results_repository_push/test_job.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_detailed_finding_report`, `job_openvex_export`, `job_threat_model_report`, `job_final_report_publication`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_results_repository_push"]
  producer0["job_final_publication_gate"]
  input0["publication_gate_decisions"]
  input_schema0["appsec-review/final-publication-gate/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_final_report_publication"]
  input1["final_report_publications"]
  input_schema1["appsec-review/final-report/4"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_final_report_publication"]
  input2["final_report_sarif"]
  input_schema2["application/sarif+json;version=2.1.0"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_final_report_publication"]
  input3["final_report_sarif_accounting"]
  input_schema3["appsec-review/sarif-export-result/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  output0["results_repository_push_receipt"]
  output_schema0["appsec-review/results-repository-push/1"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->

## Configuration

Enable per host in the untracked `APPSEC_REVIEW_EXCLUSIONS_FILE` (`data/local-exclusions.toml`):

```toml
[jobs.job_results_repository_push.settings]
enabled = true
repository = "william-sollers_xbox/appsec-review-run-data"
branch = "main"
destination_prefix = "runs"
token_env = "APPSEC_XBOX_PUSH_TOKEN"
```
