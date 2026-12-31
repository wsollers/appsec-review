---
title: "review_intake"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_review_intake"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# review_intake

## Purpose

What exact target, configuration layers and pre-existing binary publications does this review
start from? Intake publishes a run binding and bounded inventory coverage, together with model
readiness evidence. It refuses empty bounded-text intake, changed source identities and unusable
required binary publications; it does not acquire targets, decompile binaries or establish that
the accepted inventory covers all target behavior.

<!-- generated:begin job=job_review_intake -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

review_intake

Job: `job_review_intake`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `binary_evidence` | `binary_evidence.resolve_publications` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L518) |
| `model_preflight` | `model_preflight.resolve_models` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L304) |
| `model_preflight` | `model_preflight.verify_models` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L310) |
| `prepare_target` | `prepare_target.fingerprint_target` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L510) |
| `prepare_target` | `prepare_target.resolve_target` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L494) |
| `prepare_target` | `prepare_target.validate_target` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L498) |
| `publish_intake` | `publish_intake.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L558) |
| `resolve_configuration` | `resolve_configuration.fetch_config` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L345) |
| `resolve_configuration` | `resolve_configuration.freeze_config` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L487) |
| `resolve_configuration` | `resolve_configuration.resolve_layers` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_intake/job.py#L356) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `binary_evidence` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `model_preflight` | `model_preflight` | `appsec-review/model-preflight/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_intake` | `publish_intake` | `appsec-review/review-intake/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_review_intake/test_model_preflight.py`<br>`tests/integration/job_review_intake/test_review_intake.py` |
| live | None declared |
| unit | `tests/unit/job_review_intake/test_binary_evidence.py`<br>`tests/unit/job_review_intake/test_configuration.py`<br>`tests/unit/job_review_intake/test_contract.py`<br>`tests/unit/job_review_intake/test_models.py`<br>`tests/unit/job_review_intake/test_target.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_target_acquisition`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_review_intake"]
  output0["binary_evidence"]
  output_schema0["appsec-review/binary-evidence-intake/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["model_preflight"]
  output_schema1["appsec-review/model-preflight/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["review_intake"]
  output_schema2["appsec-review/review-intake/1"]
  job --> output2
  output2 -. schema .-> output_schema2
```

<!-- generated:end -->

## Process

Source: [intake handlers](../../src/appsec_review/jobs/job_review_intake/job.py) and
[inventory and raw snapshot](../../src/appsec_review/jobs/cataloging.py). External observations
follow [job input contracts](../architecture/job-input-contracts.md); freezing host bindings is
documented in [image-pin verification](image-pin-verification.md#frozen-configuration).

### `model_preflight`

1. Hash-verify the resolved configuration; classify configured model pairs using enabled
   jobs and model settings, then check every distinct pair once per provider.
2. In the wired production path, write `out/model_preflight/model-preflight.json`; unavailable
   non-required pairs become `producer_blocked`, `retryable=True`. Raise `ModelPreflightBlocked`
   for any unavailable required pair, after retaining the report. The configured refusal fallback
   models are checked too when a required model uses their provider; an unavailable one is the same
   retryable gap and never blocks the review.
3. A directly constructed fixture without a callback returns `NOT_APPLICABLE` and a reason;
   this is not the hard gate's behavior and is not evidence that a provider was checked.

### `resolve_configuration`

1. Read the base source identity from the frozen configuration manifest.
2. Require the host-pins layer last. Verify its bytes/hash/document; verify profile and optional
   capacity-overlay identities, order and allowed override keys, then the optional local-exclusions
   layer, which must follow them. Reject inconsistent layers. If `job_results_repository_push` is
   enabled, its token environment variable must be non-empty. In the wired production path, verify the
   Docker daemon and image of every configured Windows build script, within 30 seconds each.
3. Return the run-owned TOML path/hash and verified layers from `freeze_config`; do not replace
   the run's configuration with current host files.

### `prepare_target`

1. Resolve the supplied target directory. Inventory its files with the configured exclusions. There
   is no limit on the number of files or their total size; a file larger than
   `[inventory].max_file_bytes` (`67108864`) is a named `file_too_large` gap. Record omitted
   paths, asset exclusions and discovery counts. Perforce client files are left out and only counted.
2. If no bounded text files remain, raise `TargetIntakeError`. Convert non-policy inventory
   omissions to path-scoped records without discarding the raw coverage detail.
3. Recompute `source_fingerprint` and require equality with the planning fingerprint. Despite
   the output's legacy algorithm label, the helper hashes all regular non-VCS target bytes
   and symlink identities, including catalog-excluded bytes.
4. If a matching acquisition record exists (or `job_target_acquisition` published `current`
   `Artifact`s), copy its verified manifest into this attempt and record the external acquisition
   identity. Absence of such a record is not an instruction to acquire a target.

### `binary_evidence`

1. Resolve each configured binary in the content-addressed publication store. Verify its
   publication and compare processor, compiler specification, loader and debug-symbol hash
   with the configured request.
2. Reject an unusable required publication. For an optional unavailable publication, retain
   `binary_decompilation_unavailable` as payload detail and emit `input_unavailable`,
   `retryable=True`, scoped to the binary ID.
3. Record external observations only for resolved publications; write
   `out/binary_evidence/binary-evidence.json` with manifest identities and publication coverage.
   Never invoke Ghidra here.

### `publish_intake`

1. Require configuration, target fingerprint, preflight and binary-resolution results.
2. Write `out/review_intake/review-intake.json` linking those records. Stream inventory,
   acquisition, binary, and preflight `appsec-review/producer-gap/1` records to `gaps.jsonl`.
3. Seal `jobs/job_review_intake/default/attempt_<NNNN>/` read-only (`chmod a-w`), write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), and atomically flip
   `jobs/job_review_intake/default/current -> attempt_<NNNN>`, retaining raw acquisition/coverage
   facts rather than interpreting target content as instructions.

## Dataflow

```mermaid
flowchart LR
  config["manifest.json + resolved.json"] --> job["job_review_intake"]
  job --> layers["resolve_configuration.resolve_layers"]
  job --> preflight["model_preflight.verify_models"]
  target["target checkout"] --> validate["prepare_target.validate_target"]
  validate --> fingerprint["prepare_target.fingerprint_target"]
  acquisition["target_acquisition / system_acquisition"] --> fingerprint
  binary["binary_publication: decompilation"] --> resolve["binary_evidence.resolve_publications"]
  resolve -. "input_unavailable" .-> gaps["streaming gaps.jsonl"]
  validate -. "producer_reported_gap" .-> gaps
  preflight -. "producer_blocked" .-> gaps
  layers --> publish["publish_intake.publish_handoff"]
  preflight --> publish
  fingerprint --> publish
  resolve --> publish
  gaps --> publish
  publish --> output["current/out/{review_intake,binary_evidence,model_preflight}/ + status.json"]
```

## Gaps

`coverage_gap_records` excludes `excluded_directory`; configured path/asset exclusions are
recorded policy, not lost-coverage gaps. Remaining inventory reasons include
`symlink_excluded`, `non_regular_descriptor`, `path_not_utf8`, `path_too_long`, `file_too_large`,
`binary_source_file` and `inventory_bound_reached`. They stream to `gaps.jsonl` as `appsec-review/producer-gap/1` records
with `producer_reported_gap`, `retryable=False`, at target validation and publication. They still
describe unreviewed content; false does not mean advisory.

At publication, acquisition reason `component_acquisition_failed` becomes `producer_failed`.
That reason, `component_not_acquired` and `target_changed_since_acquisition` have
`retryable=True`; other acquisition reasons retain `producer_reported_gap` with false.
Optional binary failures emit `input_unavailable` with true; disabled-only and refusal-fallback
model failures emit `producer_blocked` with true. Required binary/model failures, changed target/configuration,
invalid manifests and publication errors fail the attempt before `current` is updated instead of
publishing a successful gap result. See [job interchange](../architecture/job-interchange.md) for
canonical accounting. No known omission is automatically on a walk's expected-gaps list.

## Acceptance

1. **A. Inputs:** Match frozen layer hashes, target fingerprint, acquisition observation and
   binary manifest observations to the claim's external selections. Distinguish an absent
   acquisition record from a supplied manifest that failed integrity.
2. **B. Independent comparison:** Compare accepted file count/bytes, omitted-path counts and
   descriptor counts with a separate target listing under the same policy. Independently
   hash the target and configured binary/request identities; compare preflight pairs with
   retained provider responses. Record each unverified quantity.
3. **C. Gaps:** Read `gaps.jsonl` (`appsec-review/producer-gap/1`), group by cause and
   path/binary/model, and reconcile repeated inventory observations rather than summing copies as
   separate missing files. Classify real omissions and stop for causes not approved in the walk.
4. **D. Baseline:** After checks A–C, use `stepwise.py accept` and record corpus namespace and
   baseline for target/configuration identities, inventory counts and external selections under
   `jobs/job_review_intake/default/current/out/`.

## Resume and invalidation

Each execution runs inside a fresh `jobs/job_review_intake/default/attempt_<NNNN>/` directory
without transplanting failed-attempt unit outputs, sealing `REVIEW_INTAKE`, `BINARY_EVIDENCE`, and
`MODEL_PREFLIGHT` read-only (`chmod a-w`) and atomically flipping `current -> attempt_<NNNN>`.
`external_input_identity` binds the selected acquisition manifest hash/schema and every binary's
binary/manifest identity (or explicit unavailable/not-applicable selection), while
`source_fingerprint` hashes all regular non-VCS target bytes and symlink identities.

Running `--restart-from-job` on `job_review_intake` invokes `prepare_topological_restart`,
unlinking `current` on `job_review_intake` and every transitive downstream job in the review graph
while preserving historical `attempt_<NNNN>` directories for forensics. See
[jobs and runtime](../architecture/jobs-and-runtime.md), [recovery and repair](recovery-repair.md)
and [job-local operational tuning](job-tuning.md).
## Model usage

The wired preflight calls provider availability checks, with no review role or persona.
It uses the same enabled-pair policy as [model connectivity](job_model_connectivity.md), but
intake itself is reusable and is not the always-fresh gate. A passing response does not imply
any review prompt, inference budget or downstream task has been exercised.
