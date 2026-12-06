---
title: "image_pin_verification"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_image_pin_verification"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---

# image_pin_verification

## Purpose

Do the images selected by the frozen review configuration resolve on their selected daemon to their
expected identities? This pre-intake gate publishes expected/observed image bindings and stops
on missing, moved or uninspectable images. It does not build, pull or re-pin images, prove tool
behavior, or substitute an image-ID comparison for signature verification.
With the [optional Windows build profile](windows-msvc-build.md), the MSVC tag is inspected
on its named Docker context, never by looking up a same-named image on the Linux daemon.

<!-- generated:begin job=job_image_pin_verification -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

image_pin_verification

Job: `job_image_pin_verification`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `publication` | `publication.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_image_pin_verification/job.py#L189) |
| `selection` | `selection.resolve_pins` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_image_pin_verification/job.py#L87) |
| `verification` | `verification.inspect_images` | 1 | `owasp_verification` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_image_pin_verification/job.py#L154) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `image_pin_verification` | `publication` | `appsec-review/image-pin-verification/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_image_pin_verification/test_host_pins.py`<br>`tests/integration/job_image_pin_verification/test_image_pin_verification.py` |
| live | None declared |
| unit | `tests/unit/job_image_pin_verification/test_configuration.py`<br>`tests/unit/job_image_pin_verification/test_contract.py`<br>`tests/unit/job_image_pin_verification/test_host_pins.py`<br>`tests/unit/job_image_pin_verification/test_image_pin_update.py`<br>`tests/unit/job_image_pin_verification/test_job_graph.py`<br>`tests/unit/job_image_pin_verification/test_pins.py`<br>`tests/unit/job_image_pin_verification/test_update_boundaries.py`<br>`tests/unit/job_image_pin_verification/test_signing_selection.py`<br>`tests/signing/test_cli.py::test_pinned_images_adds_id_only_and_image_tag_pins_of_enabled_jobs` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_model_connectivity`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_image_pin_verification"]
  output0["image_pin_verification"]
  output_schema0["appsec-review/image-pin-verification/1"]
  job --> output0
  output0 -. schema .-> output_schema0
```

<!-- generated:end -->

## Process

Source: [job handlers](../../src/appsec_review/jobs/job_image_pin_verification/job.py) and
[pin selection and inspection](../../src/appsec_review/jobs/job_image_pin_verification/pins.py).
The operator-owned [host binding procedure](image-pin-verification.md) and
[signing policy](signing.md) remain separate.

### `selection`

1. Validate task order, typed settings and the presence of the inspection runner.
2. Read `containers/catalog.toml`, frozen `resolved.json` and frozen `host-pins.toml`.
   Verify the host-file hash and parsed document against `configuration_host_pins`; reject
   mismatches or an empty pin selection.
3. Select enabled non-manual catalog images, image references in enabled jobs and enabled
   telemetry PDF rendering. A manual image can still be selected through a job reference.
   Enabled CodeQL also selects every declared preinstalled build/runtime ID. Validate the
   declarations and their agreement with the frozen host document; absence or corruption is an
   input failure, not an empty selection. An explicit empty list is valid but makes no
   preinstalled-runtime readiness claim.
4. Write `image-pin-plan.json` with catalog, configuration and host-binding hashes plus each
   reference's source, tag and expected ID. Exact-ID selections retain `tag: null` and their
   immutable `image_id`; gate inspection uses that ID directly, without substituting a tag.

### `verification`

1. Inspect each distinct (Docker context, tag or exact ID) once through `inspect_image`, using its fixed command
   timeout. Preserve separate results for references sharing an inspection argument, including
   different declaration fields or tags expecting different IDs.
2. Classify valid daemon output as `matched`, `mismatched`, or `present` when the selected
   catalog row has no expected ID. Classify missing images separately from timeout, malformed
   output, command failure and operating-system inspection errors.
3. Write `image-pin-verification.json`. For every nonpassing reference, retain
   `producer_blocked`, `retryable=True`, scoped to its configuration/catalog source.
4. If any reference is nonpassing, emit failure diagnostics and raise
   `ImagePinVerificationFailed`; do not reach accepted publication.

### `publication`

1. Require successful `verification.inspect_images`.
2. Write `image-pin-verification-handoff.json` under `out/image_pin_verification/` with the
   verification reference and selected expected/observed IDs inside
   `jobs/job_image_pin_verification/default/attempt_<NNNN>/`.
3. Write `<16 KB` `status.json` (`appsec-review/instance-status/1`) with `SUCCEEDED` and zero
   gaps, seal `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. Framework or publication failure is not a successful gate.

## Dataflow

```mermaid
flowchart LR
  inputs["catalog.toml + resolved.json + host-pins.toml"] --> job["job_image_pin_verification"]
  job --> select["selection.resolve_pins"]
  select --> plan["image-pin-plan.json"]
  plan --> inspect["verification.inspect_images"]
  daemon["docker image inspect"] --> inspect
  windows["Selected MSVC tag: docker --context WINDOWS image inspect"] --> inspect
  inspect --> record["image-pin-verification.json"]
  inspect -. "producer_blocked; retryable=True" .-> failure["ImagePinVerificationFailed"]
  record --> publish["publication.publish_handoff -> out/image_pin_verification/"]
  publish --> output["chmod a-w + atomic current -> attempt_<NNNN>"]
```

## Gaps

The explicit diagnostic cause is `producer_blocked` for `missing`, `mismatched` and
`inspect_failed` pin results, with `retryable=True`. These records live in the failed
verification artifact; they are not permission to publish an accepted `current` attempt with
missing tooling. The runtime can separately account for the failed task in rejected diagnostics.
Input identity and configuration errors raise before verification; no invented pin result
stands in for an unreadable input. `present` is a passing unpinned-row status in `verify_pins`,
not evidence of an exact pin match. A walk must investigate that distinction rather than
asserting all passing rows were pinned. Any failure requires an operator decision under the
walk's terms; image repair and re-pinning are not actions performed by this job.

## Acceptance

1. **A. Inputs:** Compare the selected reference set against the enabled non-manual catalog,
   enabled job/report references and enabled CodeQL preinstalled build/runtime declarations;
   verify the frozen host-pins hash. Confirm there is no target or upstream payload consumption;
   `job_model_connectivity` is a scheduling predecessor (`Job.after`).
2. **B. Independent comparison:** Compare each expected ID with a separately recorded daemon
   inspection, including distinct tag count versus reference count. Identify any `present`
   row without an expected ID explicitly.
3. **C. Gaps:** Reconcile canonical outcomes and retained failed-pin diagnostics by reference.
   Missing, moved and uninspectable images are tooling failures, not clean coverage or
   advisory absences; a rejected attempt cannot satisfy this check.
4. **D. Baseline:** Once the gate passes and the comparisons are recorded, use
   `stepwise.py accept`; record corpus namespace and saved baseline of selected references,
   observed IDs and statuses.

## Resume and invalidation

The gate always executes (`always_execute=True`), is target-independent (`none`), and is wired via
`Job.after` rather than semantic `Job.consumes` so a fresh gate execution does not invalidate
downstream target-analysis `current` symlinks; each dispatch runs inside a fresh
`jobs/job_image_pin_verification/default/attempt_<NNNN>/` directory without persistent image
caching or unit salvage, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. A resumed dispatch re-inspects the daemon; changed host bindings do
not rewrite a frozen run configuration. Follow [host bindings](image-pin-verification.md#frozen-configuration)
for configuration changes, [jobs and runtime](../architecture/jobs-and-runtime.md) for
`ResumePlanner` identity, [job-local operational tuning](job-tuning.md) and
[image-pin-verification](image-pin-verification.md#tuning-and-whole-job-recovery-job_image_pin_verification).
Signing and launch enforcement are unchanged, and bulk-signing `skipped_absent` policy never makes
a missing image pass this readiness gate.
