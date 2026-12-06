---
title: "Cross-language CodeQL architecture"
kind: "architecture"
subsystem: "code intelligence"
status: "historical"
jobs: ["job_codeql_analysis"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---
# Cross-language CodeQL architecture

Consolidated into [Cross-language CodeQL analysis](../operations/codeql-analysis.md)
and the canonical job contract [job_codeql_analysis](../operations/job_codeql_analysis.md)
([T-133](../TODO.md)); retained as a pointer page alongside the immutable-directory and AAA-scale
runtime alignment (`T-5275`):

- **Zero-copy `CODEQL_DATABASE` directory clumps:** [`job_codeql_analysis`](../../src/appsec_review/jobs/job_codeql_analysis/job.py)
  declares `CODEQL_DATABASE` (`kind="dir"`, schema `appsec-review/codeql-database-dir/1` in
  [`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py) and
  [`src/appsec_review/runtime/artifacts.py`](../../src/appsec_review/runtime/artifacts.py)) and
  publishes each scope's finalized database under
  `runs/<run_id>/jobs/job_codeql_analysis/<instance>/current/out/codeql_database/` sealed read-only
  (`chmod a-w`) before the atomic `current -> attempt_<NNNN>` symlink flip, without
  `shutil.copytree` duplication or `database_file_limit` / `database_bytes_limit` caps.
- **Read-only database mounts with container-local writable overlays:**
  [`CodeQLExecutor`](../../src/appsec_review/codeql/runtime.py) stages `database_source` mounts
  read-only for `src.zip` and `db-<lang>/default/*` relation directories while attaching a
  container-local writable `db-<lang>/default/cache` overlay for SARIF (`appsec-review/codeql-query-checkpoint/3`)
  and graph-export (`appsec-review/codeql-export-checkpoint/2`, `appsec-review/codeql-graph-export/1`)
  queries.
- **Unbounded AAA scale and streaming gaps:** corpus-dropping caps (`max_files`, `max_units`) are
  removed in favor of streaming scope cursors and `job_target_catalog` disposition partitioning
  (`FIRST_PARTY`, `THIRD_PARTY`, `GENERATED`, `TEST`), while per-instance diagnostics stream to
  `gaps.jsonl` (`appsec-review/producer-gap/1`) alongside the `<16 KB` `status.json`
  (`appsec-review/instance-status/1`).
