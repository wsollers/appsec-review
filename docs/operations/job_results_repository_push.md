---
title: "results_repository_push"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_results_repository_push"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# results_repository_push

## Purpose

`job_results_repository_push` is an opt-in terminal export job (`enabled = false` in the default
recipe) that publishes verified run reports, dossiers, SARIF, OpenVEX, and configuration provenance
from a completed review into a dedicated private results repository. The code accepts one repository
owner only, `ALLOWED_REPOSITORY_OWNER` in
[`settings.py`](../../src/appsec_review/jobs/job_results_repository_push/settings.py). Any other owner
or organization is refused both at configuration load and at execution time.

<!-- generated:begin job=job_results_repository_push -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

results_repository_push

Job: `job_results_repository_push`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `publish` | `publish.push_results` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_results_repository_push/job.py#L586) |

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
repository = "<allowed-owner>/<results-repository>"
branch = "main"
destination_prefix = "runs"
token_env = "APPSEC_XBOX_PUSH_TOKEN"
```

The token must be in the environment variable that `token_env` names. Without it the job fails.

## Process

The job has one step, `publish.push_results`, and runs after the publication gate and every report job.

1. Collect the declared outputs of the publication gate and the final report. The job fails when they
   are missing. Outputs of the detailed finding report, dossiers, OpenVEX and threat model report are
   added when they exist, and so are the configuration manifest and the monitor snapshot of the run.
   Symbolic links are refused.
2. Check the limits, before anything is uploaded:

   | Setting | Default | When exceeded |
   | --- | --- | --- |
   | `max_files` | `10000` | The job fails |
   | `max_total_bytes` | `536870912` | The job fails |
   | `max_single_file_bytes` | `99614720` | The file is stored as `.gz`, or left out if that is still too large. Both are gaps (`oversize_file_compressed_gzip`, `oversize_file_omitted`) |

3. Upload through the GitHub API to `<destination_prefix>/<product>/<run_id>/`, as one commit and
   never with a force update. The product part is left out when the product isn't known. A missing
   branch is created. `export-manifest.json` lists the path, size and SHA-256 of every file.
4. Write `out/results_repository_push_receipt/results-repository-push.json` with the commit and the
   files, and the event `RESULTS_REPOSITORY_PUSHED`.

`timeout_seconds` (600) applies to each request. Rate limits and passing server errors are retried, and
so is a branch that moved in the meantime. Tokens are removed from error messages.

When the job is switched off, it uploads nothing and ends as `NOT_APPLICABLE`.

## Resume and invalidation

A new attempt uploads again. If the content is unchanged, no new commit is made. A failed push doesn't
change the gate, the reports or any finding; restart this job alone, see
[recovery and repair](recovery-repair.md).
