---
title: "Job input and dispatch contracts"
kind: "architecture"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_artifact_indexing", "job_binary_evidence_indexing", "job_build_environment_analysis", "job_build_iteration", "job_ci_configuration_analysis", "job_evidence_collection", "job_language_build", "job_project_build", "job_target_catalog", "job_third_party_data_sync"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Job input and dispatch contracts

First-class Python `Artifact` objects ([`src/appsec_review/runtime/artifacts.py`](../../src/appsec_review/runtime/artifacts.py)
and [`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py)) are the
single input, output, and dependency authority across all 71 registered jobs (`T-5275`).
Producers declare `PRODUCES: tuple[Artifact, ...]` (`Job.produces`), and consumers import those
exact `Artifact` Python objects to declare `CONSUMES: tuple[Artifact, ...]` (`Job.consumes`).
There are no per-job `datasets.py` files, no `handoff.json` or `latest.json` pointer envelopes,
and no parallel `InputRequirement` / `DatasetDeclaration` registries.

## First-class `Artifact` declarations

Each `Artifact` is a frozen, value-typed dataclass defined in
[`runtime/artifacts.py`](../../src/appsec_review/runtime/artifacts.py) and cataloged centrally in
[`jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py) (`ARTIFACTS_BY_JOB`):

| Field | Meaning |
| --- | --- |
| `job` | Owning producer `job_id` (`jobs/<job_id>/<instance>/current/out/<name>/`) |
| `name` | Stable artifact directory slug under `out/<name>/` (`[a-z0-9][a-z0-9._-]*`) |
| `pattern` | Relative file glob within `out/<name>/` (for example `*.sqlite`, `*.json`, `*.jsonl`, or `*`) |
| `kind` | Closed storage kind: `"file"`, `"json"`, `"jsonl"`, `"sqlite"`, or `"dir"` (zero-copy directory clump) |
| `optional` | Whether an enabled producer may complete cleanly without publishing files for this artifact (`bool`) |
| `schema` | Payload or index schema identifier (for example `appsec-review/retrieval-index/2` or `appsec-review/codeql-database-dir/1`) |
| `step` / `family` | Producing step name and logical dataset family for inventory and audit reporting |
| `disposition` | Visibility rule: `"indexed"`, `"artifact_only"`, or `"protected"` |
| `authority` | Evidence class. Values in use: `"producer_evidence"`, `"routing_context"`, `"operational"`, `"provisional"`, `"reference"`, `"derived_index"` |
| `sensitivity` | Handling class. Values in use: `"internal"`, `"sensitive"`, `"target_source"` |
| `store` / `indexes` / `query_route` | Storage surface, logical retrieval index names, and bounded MCP/retrieval query route |

[`scripts/documentation.py`](../../scripts/documentation.py), run by
[`scripts/generate-docs.sh`](../../scripts/generate-docs.sh), writes each job's `consumes`,
`schedule_after`, `dispatch`, `target_access` and `always_execute` as `appsec-review/job-contract/2`
into `docs/generated/inventory.json` and the generated documentation tables, directly from the live
`Job` objects ([`runtime/job.py`](../../src/appsec_review/runtime/job.py)).

## Registry validation, dispatch classes, and DAG derivation

[`runtime/registry.py`](../../src/appsec_review/runtime/registry.py) (`validate_registry_contracts`,
invoked by `builtin_registry()`) validates the graph of all 71 jobs at import/build time:

1. Every artifact in `job.produces` declares `artifact.job == job.job_id` with a unique `artifact.name`
   within that producer, and no job consumes its own artifact.
2. Every artifact in `job.consumes` resolves to a registered producer and is an exact member of
   `producer.produces` (`artifact in producer.produces`).
3. Every `schedule_after` target is a registered upstream job, and the combined dependency graph
   (`{a.job for a in job.consumes} | set(job.schedule_after)`) is acyclic.

[`orchestration/topology.py`](../../src/appsec_review/orchestration/topology.py) (`wave1_dependencies`)
and the Dagster adapter derive the execution DAG directly from `{a.job for a in job.consumes}`
(`job.consumed_jobs`) plus explicit ordering-only `schedule_after` edges, projecting disabled jobs
transparently while removing redundant transitive scheduling edges. Direct `GraphRunner` and
Dagster `wave1_review` execute the exact same dependency projection.

[`runtime/contracts.py`](../../src/appsec_review/runtime/contracts.py) defines two orthogonal
operational enums alongside `Artifact` edges:

- **`DispatchClass`**:
  - `REVIEW_GRAPH` (`"review_graph"`): the 69 review-graph jobs (enabled or disabled via
    `[jobs.<job_id>.settings].enabled`).
  - `INTERNAL_TRANSACTION` (`"internal_transaction"`): `job_build_iteration`, invoked per node
    transaction by the language-build iteration controller rather than as an unconditional top-level
    DAG vertex.
  - `MAINTENANCE` (`"maintenance"`): `job_third_party_data_sync`, run on schedule or
    explicit operator trigger outside target review runs.
- **`TargetAccess`**: `CHECKOUT`, `ACCEPTED_EVIDENCE` or `NONE`. Only `CHECKOUT` jobs
  (`job_review_intake`, `job_target_catalog`, `job_source_history_analysis`,
  `job_evidence_collection`, etc.) get `JobContext.target_root` and are bound to the target's source
  fingerprint. For the other two the target root is `None` and the recorded fingerprint is `none`:
  `ACCEPTED_EVIDENCE` jobs, such as the review, the gate and the reports, read only published
  artifacts, and `NONE` jobs, such as the operational checks and the binary jobs, need no target.

## Admission and read receipts
<a id="admission-and-read-receipts"></a>

Under the immutable directory protocol (`appsec-review/immutable-directory/1`), runtime input/output
custody is enforced directly by [`JobContext`](../../src/appsec_review/runtime/job.py) and
[`runtime/artifacts.py`](../../src/appsec_review/runtime/artifacts.py) without `handoff.json`,
`latest.json`, `read_receipts`, or recursive SHA-256 `tree_manifest` walks:

### `JobContext` producer helpers

Producers write exclusively inside their active attempt directory
`runs/<run_id>/jobs/<job_id>/<instance>/attempt_<NNNN>/`:

- `output_dir(artifact)`: validates `artifact in job.produces` and returns `attempt_root / "out" / artifact.name`.
- `output_file(artifact, relative_path)`: resolves a safe relative destination inside `out/<artifact.name>/`
  (rejecting `..` or absolute paths).
- `write_json(artifact, relative_path, payload)` (plus `write_bytes`, `write_text`, `write_jsonl`):
  writes deterministic UTF-8 payloads into `out/<artifact.name>/`.
- `open_sqlite_output(artifact, filename="index.sqlite")`: validates `artifact.kind == "sqlite"`
  and prepares the attempt-owned SQLite output path under `out/<artifact.name>/`.
- `record_gap(gap)`: takes a `ProducerGap`, a mapping or a text, and streams one validated
  `appsec-review/producer-gap/1` line to `attempt_<NNNN>/gaps.jsonl` via `GapStreamWriter` in `O(1)`
  memory with unbounded count.

Every producer helper takes the keyword `instance`, default `"default"`.

On clean instance completion, `JobRunner` flushes `gaps.jsonl`, `fsync`s all published files, seals
`out/` read-only (`seal_tree`: `chmod a-w` on files, `0o555` on directories), writes `<16 KB`
`status.json` (`appsec-review/instance-status/1`), and atomically flips
`jobs/<job_id>/<instance>/current -> attempt_<NNNN>` (`os.symlink` + `os.replace`).

### `JobContext` consumer helpers

Consumers read upstream outputs exclusively through `jobs/<job_id>/*/current/out/<artifact_name>/`;
every helper first verifies `artifact in job.consumes`:

- `inputs(artifact)`: returns a list of `ResolvedInput` (`artifact`, `instance`, `path`,
  `relative_path`) across completed `current` instances matching `artifact.pattern` (or the
  directory `out/<artifact.name>` when `artifact.kind == "dir"`). Unsealed or failed `attempt_*`
  directories without a `current` symlink are never visible.
- `require_inputs(artifact)`: raises `FileNotFoundError` when an artifact that is not `optional`
  has no published matches.
- `read_json_inputs(artifact)` and `read_first_json(artifact)`: decode all JSON artifacts as
  `(instance, payload)` pairs, or the first one alone (`None` when there is none).
- `iter_jsonl_inputs(artifact)`: streams `(instance, record)` pairs line-by-line in `O(1)` memory
  without loading multi-million-row JSONL artifacts into RAM.
- `sqlite_inputs(artifact)`: like `inputs`, for SQLite artifacts. `ResolvedInput.connect_sqlite()`
  opens a shard read-only via `file:<path>?mode=ro&immutable=1`.
- `dir_inputs(artifact)`: like `inputs`, for zero-copy `kind="dir"` clumps (`CODEQL_DATABASE`,
  `BUILD_WORKSPACES`, `PROBE_WORKSPACES`, `SANITIZER_BUILD_WORKSPACES`, `CPP_CASE_MATERIAL`,
  `CPG_BINARY`, `LEAN_BUILD_CACHE`) without `shutil.copytree`.
- `upstream_statuses(job_id)` and `iter_upstream_gaps(job_id)`: read upstream
  `current/status.json` (`appsec-review/instance-status/1`) summaries and stream upstream
  `current/gaps.jsonl` (`appsec-review/producer-gap/1`) records when a job inspects upstream
  partial/unavailable coverage.

The runner doesn't refuse a job because an input is missing: each job checks its own inputs, and
either refuses with the missing one named or records a gap. `job_test_coverage` and
`job_profile_data` refuse without the target catalog. Without an accepted output of
`job_language_build` or `job_artifact_indexing` they go on and record
`language_build_unavailable` or `artifact_indexing_unavailable`, also when that producer is enabled
and failed or never ran; the text after the colon says whether it was disabled.

Each attempt's `claim.json` (`appsec-review/attempt-claim/2`) pins `resolved_config_sha256`,
`job_config_sha256`, `source_fingerprint`, `input_identity`, and `upstream_attempts`
(`{producer_job_id: {instance: attempt_<NNNN>}}` resolved from `current` symlinks at dispatch) so
[`ResumePlanner`](../../src/appsec_review/runtime/resume.py) deterministically detects any upstream
attempt flip.

Only an explicitly selected development profile (`DEVELOPMENT_PROFILES` in
[`config/development.py`](../../src/appsec_review/config/development.py)) may set
`development.input_overrides` for a job; every other layer is refused. The table is validated and
is part of the job configuration hash. The replacement itself is not connected at present: nothing
writes the edited copies into an attempt's claim, so a review still reads the accepted inputs, and
no status field or gate marks a run as overridden.

## Retired contract machinery (`T-5275`)

The legacy handoff/admission stack has been deleted rather than wrapped:

- Deleted runtime modules: `runtime/consume.py`, `runtime/inputs.py`, `runtime/datasets.py`,
  `runtime/handoff.py`, `runtime/failure_replay.py`, `runtime/checkpoints.py`,
  `runtime/equivalence.py`, `storage/admission.py`, and all 51 `jobs/job_*/datasets.py` files.
- Removed on-disk files and caps: no `handoff.json`, no `latest.json`, no `data/shared/<job_id>/`,
  no `read_receipts` task-receipt injection, no recursive SHA-256 `tree_manifest` directory walks,
  and no `MAX_MANIFEST_BYTES` / `MAX_REFERENCES` ceilings.

The [consumer read-path inventory](job-consumer-read-paths.md) lists all 71 jobs and their
principal `Artifact` read boundaries.
