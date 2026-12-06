---
title: "Target acquisition"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_target_acquisition"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---

# Target acquisition

## Purpose

`job_target_acquisition` materializes or re-verifies the configured components of a requested
review system before intake. It answers which pinned source components are available and which
bytes their composed root contains. A system can combine Git, Perforce and supported code-review
exports; it is not necessarily one repository. Acquisition provenance is operational metadata,
not a finding or proof of complete coverage. An existing component is never pulled, replaced or
repaired by this gate. With no requested system, it records non-applicability without changing
the target.

<!-- generated:begin job=job_target_acquisition -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

target_acquisition

Job: `job_target_acquisition`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acquisition` | `acquisition.acquire_components` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_acquisition/job.py#L148) |
| `publication` | `publication.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_acquisition/job.py#L216) |
| `selection` | `selection.resolve_system` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_target_acquisition/job.py#L125) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `target_acquisition` | `publication` | `appsec-review/target-acquisition-job/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `target_acquisition_plan` | `selection` | `appsec-review/target-acquisition-job/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `target_acquisition_result` | `acquisition` | `appsec-review/target-acquisition-job/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `target_acquisition_system_manifest` | `acquisition` | `appsec-review/target-system-acquisition/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_target_acquisition/test_target_acquisition.py` |
| live | None declared |
| unit | `tests/unit/job_target_acquisition/test_review_evidence.py`<br>`tests/unit/job_target_acquisition/test_signal_termination.py`<br>`tests/unit/job_target_acquisition/test_configuration.py`<br>`tests/unit/job_target_acquisition/test_contract.py`<br>`tests/unit/job_target_acquisition/test_handlers.py`<br>`tests/unit/job_target_acquisition/test_job_graph.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_image_pin_verification`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_target_acquisition"]
  output0["target_acquisition"]
  output_schema0["appsec-review/target-acquisition-job/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["target_acquisition_plan"]
  output_schema1["appsec-review/target-acquisition-job/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["target_acquisition_result"]
  output_schema2["appsec-review/target-acquisition-job/2"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["target_acquisition_system_manifest"]
  output_schema3["appsec-review/target-system-acquisition/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

The [job implementation](../../src/appsec_review/jobs/job_target_acquisition/job.py) calls the
[acquisition implementation](../../src/appsec_review/target_acquisition/acquire.py).
The [operator procedure](target-acquisition.md) owns provider configuration and credentials.
This job has no model dispatch.

### `selection`

1. `resolve_system`: read the requested system selector and the run's frozen configuration.
2. Reject an invalid or unknown system, a target root different from its composed root, or
   invalid topology/settings. These are execution failures, not successful empty acquisitions.
3. Write `TARGET_ACQUISITION_PLAN` (`out/target_acquisition_plan/target-acquisition-plan.json`,
   `appsec-review/target-acquisition-job/2`), binding the configuration digest and selected
   component specifications. Without a selector, write `requested: false`; do not select a default
   system.

### `acquisition`

1. `acquire_components`: for an unrequested plan, write `NOT_REQUESTED` in the result and return
   terminal status `NOT_APPLICABLE`.
2. Otherwise acquire components concurrently within the configured component bound. Existing
   checkout/record pairs take the verification path; new components are materialized in staging,
   inspected, fingerprinted, and moved into place only after checks succeed.
3. Preserve component-scoped reasons from provider, source, and verification checks, streaming
   `appsec-review/producer-gap/1` records to `gaps.jsonl` (`component_acquisition_failed` as
   `producer_failed`, other path reasons as `producer_reported_gap`, with retry flags as specified
   below).
4. Write `TARGET_ACQUISITION_RESULT` (`out/target_acquisition_result/target-acquisition-result.json`,
   `appsec-review/target-acquisition-job/2`). Copy the composed manifest to
   `TARGET_ACQUISITION_SYSTEM_MANIFEST` (`out/target_acquisition_system_manifest/system-manifest.json`,
   `appsec-review/target-system-acquisition/1`) only when present and its bytes match the reported
   digest.
5. Continue for domain status `COMPLETE` or `PARTIAL`. If no component is available, or acquisition
   was refused, raise `TargetAcquisitionFailed` after retaining the attempt diagnostics. A manifest
   hash race also fails execution before `current` moves.

### `publication`

1. `publish_handoff`: write `TARGET_ACQUISITION` (`out/target_acquisition/target-acquisition-handoff.json`,
   `appsec-review/target-acquisition-job/2`) inside
   `jobs/job_target_acquisition/default/attempt_<NNNN>/out/` with the result, optional copied
   manifest, and composed-system identities.
2. Keep canonical gap records streamed by `acquisition.acquire_components` in `gaps.jsonl`;
   publication adds no duplicate gap records.
3. Seal `attempt_<NNNN>` read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), and atomically flip `current -> attempt_<NNNN>`. The four
   declared `Artifact` outputs are `target_acquisition_plan`, `target_acquisition_result`,
   conditional `target_acquisition_system_manifest`, and `target_acquisition`; the generated
   declarations above are the path/schema authority.

## Dataflow

```mermaid
flowchart TD
  config["Frozen configuration + requested system"] --> job_target_acquisition
  job_target_acquisition --> select["selection.resolve_system"]
  select --> plan["out/target_acquisition_plan"]
  plan --> acquire["acquisition.acquire_components"]
  acquire --> existing["Existing pair: verify without fetching"]
  acquire --> new["New component: stage, inspect, fingerprint"]
  existing --> result["out/target_acquisition_result"]
  new --> result
  acquire --> manifest["out/target_acquisition_system_manifest, when verified"]
  acquire --> gaps["gaps.jsonl: producer_failed / producer_reported_gap"]
  acquire --> failure["No available component or integrity failure: stop"]
  result --> publish["publication.publish_handoff"]
  manifest --> publish
  publish --> final["current/out/target_acquisition: operational provenance"]
  new --> tree["Composed target root"]
  tree --> intake["job_review_intake: fingerprint and bind acquisition record"]
```

## Gaps

These are source reason labels streamed to `gaps.jsonl` (`appsec-review/producer-gap/1`).
[`path_gap_records`](../../src/appsec_review/interchange.py) preserves the component/path scope.
Only `component_acquisition_failed` and `component_not_acquired` are marked retryable by this
job. All other reported reasons have `retryable: false`; that is not an advisory or expected-gap
classification. An execution failure is separately represented in `status.json` and `gaps.jsonl`
without advancing `current`.

| Reasons / failure | Condition and walk expectation |
|---|---|
| `component_acquisition_failed` | A component could not be acquired or was refused. Canonical code `producer_failed`, retryable. Resolve the cause before an authorized retry; available siblings do not erase the missing component. |
| `component_not_acquired` | A configured but unselected component is absent. Canonical code `producer_reported_gap`, retryable. The job normally selects every configured component; the acquisition helper also supports explicit subsets. |
| `component_verification_failed`, `unconfigured_system_entry` | Recorded bytes/specifications no longer agree, or the composed root contains an unconfigured entry. Nonretryable reported gaps; preserve the discrepancy for an operator decision. |
| `symlink_materialized_as_text`, `git_lfs_object_not_fetched` | A Git checkout contains a textual link or unresolved LFS pointer rather than the referenced content. Compare the actual materialization, not the expected linked file. |
| `submodule_not_materialized`, `submodule_depth_exceeded`, `submodule_url_missing`, `submodule_url_refused`, `submodule_checkout_failed`, `submodule_commit_mismatch` | Submodule policy, bounds, location, fetch, or identity prevented full materialization. Check each component-relative path and pinned gitlink. |
| `gap_list_truncated` | The provider gap list reached its bound. The retained list is not exhaustive. |
| `perforce_revision_unavailable`, `perforce_symlink_skipped`, `perforce_digest_unverified` | Perforce revision, link materialization, or digest verification was unavailable. Check the retained per-file manifest against the requested changelist. |
| `change_base_unavailable`, `change_diff_failed`, `change_diff_too_large` | A review export cannot supply its complete bounded base-to-head diff. The acquired head is not evidence that change context is complete. |
| `review_approvals_unavailable`, `review_approval_times_unavailable`, `review_commits_truncated`, `review_commit_ids_rejected`, `review_head_not_in_commit_list`, `review_not_merged` | Review metadata is incomplete or does not establish the claimed merged state. Compare provider facts and retained export bounds; do not infer approval or merge. |
| Invalid selector/configuration/root, unavailable whole system, changed manifest bytes | The gate fails before `current` moves rather than publishing empty output. Diagnose the retained `attempt_<NNNN>`; do not classify a failed gate as an advisory gap. |

`target_changed_since_acquisition` belongs to the later intake-record check in the shared
acquisition module, not this gate's successful component-acquisition path.
Any cause absent from the walk's confirmed expected-gap list requires the user's decision.

## Acceptance

Apply the [four walk checks](../processes/walk-charter.md#5-accepting-a-job-the-four-checks):

- **A. Inputs:** bind the frozen configuration digest, selector, component specs, and composed
  target root. `Job.consumes` is empty (`()`); the scheduling predecessor is not a semantic input
  grant.
- **B. Independent comparison:** compare component commits/changelists, component manifest
  hashes, and the composed tree hash in `current/out/` with independently inspected source/host
  truth. For a repeat invocation, confirm existing checkouts were verified rather than fetched or
  edited. For no selector, confirm no acquisition occurred.
- **C. Gaps:** reconcile component results, original path reasons, `gaps.jsonl`, and any
  rejected `attempt_<NNNN>`. Verify the copied manifest digest independently; a partial system is
  not complete just because intake can inspect its root.
- **D. Baseline:** record the explicitly accepted system/component corpus, pins, and expected
  omissions. A changed component set or missing source is not an automatic baseline update.

## Resume and invalidation

`job_target_acquisition` declares `always_execute=True` and consumes zero upstream `Artifact`s,
running each dispatch in a fresh `jobs/job_target_acquisition/default/attempt_<NNNN>/out/`
directory, sealing it read-only (`chmod a-w`), and atomically flipping `current -> attempt_<NNNN>`.
It re-verifies existing component bytes, recorded specifications, and artifact hashes instead of
fetching newer source; the composed manifest is rewritten only when its canonical contents change
while invocation timestamps/actions go into the verification record. `job_review_intake` binds the
composed tree and acquisition record, so unchanged re-verification does not manufacture a new
source identity, while `--restart-from-job job_target_acquisition` topologically unlinks `current`
on `job_target_acquisition` and downstream consumers without deleting historical `attempt_<NNNN>`
directories. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[input contracts](../architecture/job-input-contracts.md), [recovery and repair](recovery-repair.md),
[job-local operational tuning](job-tuning.md), and
[target-acquisition](target-acquisition.md#tuning-and-whole-job-recovery-job_target_acquisition).
