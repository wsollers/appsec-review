---
title: "language_build"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_language_build"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# language_build

## Purpose

What did the admitted build units actually execute and produce, with what source, toolchain,
capture and product dependencies? Language-build publishes verified receipts and build indices,
reusing project-owned native, Unity and Windows build-script executions where appropriate. It refuses to call a successful
driver exit complete compiler capture, an existing file a newly built output, or a compiled
artifact proof of runtime shipment, reachability or security.

<!-- generated:begin job=job_language_build -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

language_build

Job: `job_language_build`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2421) |
| `execute` | `execute.dotnet` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `execute` | `execute.go` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `execute` | `execute.java` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `execute` | `execute.native` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `execute` | `execute.node` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `execute` | `execute.php` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `execute` | `execute.python` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `execute` | `execute.rust` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `execute` | `execute.wasm` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2312) |
| `iterations` | `iterations.dispatch` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2198) |
| `load` | `load.dotnet` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| `load` | `load.go` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| `load` | `load.java` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| `load` | `load.native` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| `load` | `load.node` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| `load` | `load.php` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| `load` | `load.python` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| `load` | `load.rust` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |
| `load` | `load.wasm` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_language_build/job.py#L2210) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | current_out | required | reject |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | current_out | required | reject |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_project_build` | `image_build_streams` | `text/plain` | current_out | optional | gap |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | current_out | required | reject |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | current_out | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `build_actions` | `acceptance` | `appsec-review/retrieval-index/2` | indexed | `build` | `find`, `query_precomputed`, `trace` |
| `build_workspaces` | `execute` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `jvm_build_actions` | `execute` | `appsec-review/retrieval-index/2` | indexed | `build` | `find`, `trace` |
| `language_build_receipts` | `acceptance` | `appsec-review/language-build-handoff/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `topology_refinement_inputs` | `execute` | `appsec-review/build-topology-refinement/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/acceptance/job_project_build/test_family_project_builds.py` |
| integration | `tests/integration/job_language_build/test_language_build_graph.py`<br>`tests/integration/job_language_build/test_native_outputs_graph.py`<br>`tests/integration/job_language_build/test_go_graph.py`<br>`tests/integration/job_language_build/test_jvm_graph.py`<br>`tests/integration/job_language_build/test_node_graph.py`<br>`tests/integration/job_language_build/test_php_graph.py`<br>`tests/integration/job_language_build/test_python_graph.py`<br>`tests/integration/job_language_build/test_rust_graph.py`<br>`tests/integration/job_language_build/test_wasm_graph.py`<br>`tests/integration/job_language_build/test_elf_host.py` |
| live | `tests/acceptance/job_language_build/test_live_build_toolchains.py`<br>`tests/acceptance/job_language_build/test_live_gradle_provenance.py` |
| unit | `tests/unit/job_language_build/test_audit_correctness.py`<br>`tests/test_windows_msvc_transport.py`<br>`tests/unit/job_language_build/test_windows_publication.py`<br>`tests/unit/job_language_build/test_jvm_acceptance.py`<br>`tests/unit/job_build_iteration/test_diagnostic_tail.py`<br>`tests/unit/job_language_build/test_contract.py`<br>`tests/unit/job_language_build/test_job_graph.py`<br>`tests/unit/job_language_build/test_job_helpers.py`<br>`tests/unit/job_language_build/test_receipts_and_paths.py`<br>`tests/unit/job_language_build/test_build_output_mapping.py`<br>`tests/unit/job_language_build/test_build_output_scope.py`<br>`tests/unit/job_language_build/test_captured_build_reconciliation.py`<br>`tests/unit/job_language_build/test_elf.py`<br>`tests/unit/job_language_build/test_go.py`<br>`tests/unit/job_language_build/test_go_build_facts.py`<br>`tests/unit/job_language_build/test_go_dependency_output_filtering.py`<br>`tests/unit/job_language_build/test_go_vendored.py`<br>`tests/unit/job_language_build/test_gradle_provenance.py`<br>`tests/unit/job_language_build/test_jvm.py`<br>`tests/unit/job_language_build/test_native_layout.py`<br>`tests/unit/job_language_build/test_native_outputs.py`<br>`tests/unit/job_language_build/test_node.py`<br>`tests/unit/job_language_build/test_node_dependency_output_filtering.py`<br>`tests/unit/job_language_build/test_node_installed.py`<br>`tests/unit/job_language_build/test_node_scripts.py`<br>`tests/unit/job_language_build/test_output_attribution.py`<br>`tests/unit/job_language_build/test_php.py`<br>`tests/unit/job_language_build/test_php_dependency_output_filtering.py`<br>`tests/unit/job_language_build/test_php_installed.py`<br>`tests/unit/job_language_build/test_python.py`<br>`tests/unit/job_language_build/test_rust.py`<br>`tests/unit/job_language_build/test_wasm.py`<br>`tests/unit/job_language_build/test_upstream_gap_contract.py`<br>`tests/unit/job_language_build/test_adapters_and_capture.py`<br>`tests/unit/job_language_build/test_execution_lanes.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_project_build`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_language_build"]
  producer0["job_build_environment_analysis"]
  input0["build_environment"]
  input_schema0["appsec-review/build-environment-analysis/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_project_build"]
  input1["topology_refinement_inputs"]
  input_schema1["appsec-review/build-topology-refinement/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_project_build"]
  input2["project_build_dispatch"]
  input_schema2["appsec-review/project-build-dispatch/3"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_project_build"]
  input3["probe_workspaces"]
  input_schema3["application/octet-stream"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_project_build"]
  input4["image_build_streams"]
  input_schema4["text/plain"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_review_intake"]
  input5["model_preflight"]
  input_schema5["appsec-review/model-preflight/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_review_intake"]
  input6["binary_evidence"]
  input_schema6["appsec-review/binary-evidence-intake/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_review_intake"]
  input7["review_intake"]
  input_schema7["appsec-review/review-intake/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_target_analysis_plan"]
  input8["planning_feedback_cache"]
  input_schema8["appsec-review/target-analysis-proposal/3"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_analysis_plan"]
  input9["analysis_plan"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_target_analysis_plan"]
  input10["analysis_plan_documents"]
  input_schema10["appsec-review/target-analysis-plan/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["target_artifact_inputs"]
  input_schema11["appsec-review/target-artifact-intake/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_catalog"]
  input12["source_files"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_target_catalog"]
  input13["declaration_symbols"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_target_catalog"]
  input14["components"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_target_catalog"]
  input15["target_documents"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_target_catalog"]
  input16["build_units"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_target_catalog"]
  input17["catalog_documents"]
  input_schema17["appsec-review/target-catalog/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  output0["build_actions"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["build_workspaces"]
  output_schema1["application/octet-stream"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["jvm_build_actions"]
  output_schema2["appsec-review/retrieval-index/2"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["language_build_receipts"]
  output_schema3["appsec-review/language-build-handoff/2"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["topology_refinement_inputs"]
  output_schema4["appsec-review/build-topology-refinement/1"]
  job --> output4
  output4 -. schema .-> output_schema4
```

<!-- generated:end -->

## Process

For an accepted [Windows MSVC dispatch](windows-msvc-build.md), this job owns the build
and publishes the returned evidence. Consult the operator guide for supported project
shapes, protected capture and the independent symbol-reader selection.

Source: [handlers and generic executor](../../src/appsec_review/jobs/job_language_build/job.py),
[capture reconciliation](../../src/appsec_review/jobs/job_language_build/capture.py),
[JVM](../../src/appsec_review/jobs/job_language_build/jvm.py) and
[Wasm](../../src/appsec_review/jobs/job_language_build/wasm.py) adapters.
[Language-build operations](language-build.md) owns family details; shared
[topology/iterations](../architecture/build-topology-and-iterations.md) and
[capture semantics](../architecture/build-environments-and-execution-capture.md) are linked rather
than redefined here.

### `iterations`

1. Resolve `project_build_dispatch` (`job_project_build`), `job_target_catalog`,
   `job_target_analysis_plan`, and `job_build_environment_analysis` outputs via `Job.consumes`
   (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`, `ctx.sqlite_inputs(...)`,
   `ctx.dir_inputs(...)`) from `jobs/<upstream>/*/current/out/`, and revalidate source, workflow,
   unique unit IDs, recipe/profile/dependency identities, preparation references and topology
   refinement. Refuse graphless/legacy execution modes and changed source bytes.
2. Select explicit recipe revisions and processing decisions. Retain upstream image failures
   and platform/policy exclusions as receipts. Consume project-owned native receipts without
   scheduling a second execution.
3. Construct `BuildIterations` from the admitted graph, selected dispatches, configuration,
   releases and output policy. Schedule serial dependency-ready nodes in the shared complete
   target/install workspace; verify product interfaces, not just predecessor statuses.
4. Invoke each production transaction through `job_build_iteration`. Generic, JVM or Wasm
   execution uses the same admitted workspace/interfaces. Configure/build commands are bounded
   by time, streams (`output_bytes = 33554432`), `build_capture.event_count_limit = 2000000`, and
   family policy, with arbitrary `artifact_count_limit` and `workspace_file_limit` truncation caps
   removed so AAA multi-target workspaces never drop produced binaries or libraries
   ([T-5275](../TODO.md)); no model supplies new commands here.
5. Capture applicable native/Rust/.NET/Go/Node/Python/PHP process execution. Reconcile only
   successful `process_exec` events as compiler authority; preserve incomplete capture, redaction
   and missing tool execution. Use family parsers for package, generated-source and output facts.
6. Recheck target identity, classify output trees and bookkeeping, validate native/Go target
   evidence, retain argv/streams and immutable artifact bytes plus zero-copy `build_workspaces`
   (`kind="dir"`). Failed build outputs are not accepted products. Commit only successful product
   transactions with confirmed cleanup; preserve diagnostics. Sibling continuation after failure
   requires a prepared receipt and confirmed cleanup; pre-receipt refusals can stop the controller
   even after rollback, and uncertain cleanup prevents safe workspace progress.

### `load`

1. Re-read accepted dispatch authority for each configured family and enforce its typed
   settings. Shared envelope/identity errors are hard failures, not missing family coverage.
2. Select Wasm output producers from configured rules rather than equating output format with
   source language. Other family selections exclude those Wasm-routed dispatches.
3. Retain project-owned native, Unity engine and Windows build-script receipts, unavailable upstream units and
   explicit platform/policy dispositions. Validate accepted Go/Rust and other family-specific
   recipe requirements; do not silently omit a planned unit whose preparation failed.
4. Record processing applicability and any unmatched configured Wasm producer reason.

### `execute`

1. In the admitted iterative path, collect the controller's receipts by output family and add
   the one-time Unity and Windows build-script receipts. For a successful Windows script, hash its
   products again and bind them to a new workspace manifest under
   `out/build_workspaces/<build-unit-id>/windows_script/`; the sealed project-build receipt is not
   changed. Do not rebuild after `iterations.dispatch`.
2. Carry both receipt gaps and delivery gaps into the family result. A family with no receipts
   is `NOT_APPLICABLE`; a failed planned unit remains a named receipt, not an absent lane.
3. Return per-family counts and statuses. The retained non-iterative implementation is not
   authority to bypass the earlier iterative-mode admission.

### `acceptance`

1. Join family receipts, controller graph and processing decisions. Name dispatch families
   outside the supported executor set rather than silently dropping them.
2. Write `accepted-language-builds.json` under `out/language_build_receipts/` binding upstream
   `current` attempt identities.
3. Build the aggregate `build_actions` and `jvm_build_actions` SQLite shards under `out/` from
   actual commands, invocations and artifact references alongside zero-copy `out/build_workspaces/`
   (`kind="dir"`).
4. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_language_build/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. Keep workspaces and exact command material distinct from sanitized
   queryable build actions.

## Dataflow

```mermaid
flowchart LR
  prepared["jobs/job_project_build/*/current/out/project_build_dispatch/"] --> job["job_language_build"]
  job --> controller["iterations.dispatch (no artifact/workspace count cap)"]
  controller --> transaction["job_build_iteration"]
  transaction --> receipts["language-build-receipt"]
  transaction -->|"admitted Windows native unit"| msvc["Isolated MSBuild + cl.exe"]
  msvc -->|"verified x64 PE/PDB; incomplete command capture"| receipts
  msvc -->|"private MSBuild binlog"| protected
  owned["project-owned native / Unity / Windows script receipts"] --> load["load"]
  prepared --> load
  controller --> load
  load --> execute["execute"]
  receipts --> execute
  execute --> publish["acceptance.publish_handoff -> out/{language_build_receipts,build_actions,jvm_build_actions}/"]
  transaction --> protected["out/build_workspaces/ (kind=dir)"]
  protected --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  publish --> current
  receipts -. "capture / product / delivery gaps" .-> gaps["streaming gaps.jsonl"]
  gaps --> current
```

## Gaps

`build_outcome` distinguishes `built`, `failed` and `not_run`; `terminal_status` still describes
the whole receipt. A completed build can therefore retain `COMPLETED_WITH_GAPS` without being
relabeled a failed build. Product-reading consumers validate bytes and enforcement separately;
controller checkpoints still require a clean `SUCCEEDED` receipt and confirmed cleanup.

This job streams preserved typed records and wrapped legacy strings to `gaps.jsonl` as
`appsec-review/producer-gap/1`. Typed build gaps distinguish `provenance_unavailable` (delivery,
output-root heuristics and specified capture uncertainty) from `producer_reported_gap` or
`producer_failed` for incomplete/forbidden build work. Legacy values are wrapped as
`producer_reported_gap`, normally `retryable=False`. Unproven native enforcement keeps products in
`rejected_artifacts` even when the build outcome is `built`. Nested failed/blocked receipt status
alone does not set canonical retryability. The framework reads the unit's own status and explicit
dispositions, including processing `GAP` dispositions, for status-derived retry accounting. Inspect
canonical outcomes rather than labeling all build gaps either retryable or advisory.

Canonical upstream causes retain their identity, code, unit/scope, retryability and evidence
references through receipt and control propagation. Cause groups are validated before merging;
identical records are deduplicated without discarding distinct or conflicting causes. The first
readable reason is presentation only, not a replacement for the retained causes. Malformed
records and foreign-unit re-declarations remain accounting failures. Legacy text keeps its
registered representation until the normal publication boundary.

| Boundary | Source-derived omissions or failures |
| --- | --- |
| Dispatch/controller | Missing immutable image/release/refinement/product evidence; unsupported/unresolved topology; unavailable dependency; selected policy/capability gaps; retained upstream preparation failure. |
| Command execution | Nonzero exit, timeout, command failure and unconfirmed cleanup. Failed command artifacts are withheld; unconfirmed cleanup stops workspace progress. |
| Capture/reconciliation | Missing or truncated capture, disabled environment capture, secret-redacted records, failed/unmatched execution, missing required compiler/linker evidence and incomplete wrapper/provenance joins. |
| Family interpretation | Invalid/unsupported .NET platform or recipe; Go catalog/metadata/target mismatch; Rust metadata or linker evidence missing; Node dependency/lifecycle or invocation/output gaps; Python package/frontend or archive mapping gaps; PHP Composer/autoload/native-tool gaps; JVM provenance and Wasm producer/output gaps. |
| Output/enforcement | Stream/capture bounds, unresolved source/output/delivery mapping, missing expected outputs, invalid native target proof or compiler profile, unsupported native product closure, and processing artifact-validation/evidence gaps. |

These are reason families emitted by the linked adapters, not invented producer-gap codes.
The `appsec-review/elf-loader-dependencies/3` reader accepts string tables across adjacent
loadable mappings only when their virtual coverage and file bytes are contiguous. Gaps,
BSS-only tails, overlapping mappings, overflow and unbacked bytes remain unparseable coverage,
not resolved dependency evidence.
Absent supported work may be `NOT_APPLICABLE`; a Windows-only or otherwise unsupported planned
unit can still carry named coverage loss. Accepted input bytes are not new compiler outputs.
Source drift, corrupt retained captures/manifests, recipe identity mismatches and invalid shared
authority fail closed; they are not successful publication with a warning.
See [job interchange](../architecture/job-interchange.md). A walk must separately approve every
actual cause and its cost, including deterministic capability limitations.

## Acceptance

1. **A. Inputs:** Match consumed `job_project_build`, `job_target_analysis_plan`,
   `job_target_catalog`, and `job_build_environment_analysis` `current` attempt bindings, selected
   recipe revision, image preparation and product-interface pins. Verify project-owned receipt
   hashes instead of treating reused execution as newly observed work.
2. **B. Independent comparison:** Account for every selected unit once as executed, reused,
   blocked, failed or not applicable. Compare command exits and successful exec-event counts
   with raw captures; compare retained output hashes/sizes, machine/format and source mappings
   against independent byte inspection. Compare workspace and installed-product counts.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes by unit,
   family and cause; reconcile output/delivery and capture omissions with receipts. Check
   rejected/failed products did not enter accepted artifacts. Stop on any cause outside the walk's
   expected-gaps list.
4. **D. Baseline:** After comparison, use `stepwise.py accept`; record corpus namespace and saved
   baseline of selected units, command/capture/output counts, reused products and coverage.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_language_build/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match ([jobs and runtime](../architecture/jobs-and-runtime.md)). Topological `--restart-from-job`
unlinks `current` on `job_language_build` and all transitive descendants while keeping valid
upstream `*/current` symlinks and historical `attempt_<NNNN>` directories intact; any rerun
executes inside a fresh `jobs/job_language_build/default/attempt_<NNNN>/` directory without
salvaging failed unit checkpoints across attempts, seals `out/` read-only (`chmod a-w`), and
atomically flips `current -> attempt_<NNNN>`. When shared `BuildIterations` state or the non-shared
verified-product receipt cache applies, `NodeBinding` and receipt fingerprints bind dependency
files, preparation, project dispatch, capture/executor identity, processing facts/decisions/modes,
family options, toolchain/provenance/layout and upstream product hashes, requiring verified
complete capture and artifacts (project-owned native execution disables the executor's private
cache).

The ELF parser identity labels freshly interpreted facts and does not rewrite immutable stored
receipts. See [job-local operational tuning](job-tuning.md) and
[language-build](language-build.md#tuning-and-whole-job-recovery-job_language_build).
