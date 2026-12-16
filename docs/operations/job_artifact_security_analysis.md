---
title: "artifact_security_analysis"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_artifact_security_analysis"]
last reconciled: "784476ed58da314ac2092cf8896804f66db2c9c6"
---

# artifact_security_analysis

## Purpose

Inspect accepted produced and target-intake artifacts with bounded format readers and applicable
pinned scanners, retaining what each scan actually examined and reported. The job separates scan
summaries, package inventory and scanner finding records. None is an adjudicated security finding;
unknown delivery, unsupported formats, disabled scanners or empty results do not prove an artifact
is safe or deployed.

Missing scanner severity and subject identity remain null on retained finding records; they are
not replaced by high severity or a synthetic subject. `severity_missing_or_unrated` and
`subject_identity_missing` travel with the record and scan summary. Such metadata gaps keep the
scan explicitly partial; they do not discard a reported finding or turn it into a clean scan.

Native scanner documents must have the adapter's expected result containers and finding identifiers.
Malformed bytes, error-shaped JSON/XML and malformed records are named parse gaps, not completed
empty scans. Legitimate empty native reports remain valid. CVE-bin-tool findings use root-array
selectors (`/0`, `/1`, …) against the original retained bytes, never the normalized `records` wrapper.

The runner narrows catalog timeout and retained-stream limits to the configured job bounds without
widening catalog limits. Native file writes receive the parser byte limit through the executor's
existing file-size limit; report and diagnostic reads are bounded before materialization. Blint's
native report set is byte-bounded and shape-checked before assembly. Truncated parser inputs and
file-size-limit outcomes remain explicit coverage gaps. Input-mount placeholders under task
`target-inputs/` and `installer-records/` are protected `artifact_scanner_io`, not finding evidence.
Archive readers reject negative member sizes before reading or moving their cursor.

Imported Wasm resources participate in feature summaries without losing import provenance.
Universal Mach-O files are recognized by bounded architecture/slice validation rather than being
treated as JVM bytecode because of their shared magic. Builtin native/package tasks now emit
bounded, unrated header/text-pattern candidates, not vulnerability verdicts or invented severity.
See [builtin artifact risks and immutable scan reuse](artifact-security-analysis.md#builtin-artifact-risk-candidates)
for inspection scope and explicit coverage limits. Results and diagnostic streams are immutable
per execution; checkpoints and indexes bind actual result content and coverage, so same-count
changed findings cannot reuse stale observations.
This includes invocation-unique native executor scratch and execution receipts, not only retained
diagnostic copies. Probe-limited JVM classes retain SpotBugs applicability with explicit partial
classification; oversized Wasm inputs publish an incomplete-input gap and no definitive negative
resource facts, even if the bounded prefix ends cleanly at a section boundary.

Local scanner stream capture now drains both pipes incrementally and retains only each configured
prefix plus one overflow byte, including under execution safety. Published bytes, hashes and
truncation flags preserve the exact retention contract. Native broker capture and file sinks retain
their separate bounds; native/live validation is not implied. See
[T-5251](../TODO.md#t-5251-bound-shared-subprocess-stream-capture-before-materialization).

<!-- generated:begin job=job_artifact_security_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

artifact_security_analysis

Job: `job_artifact_security_analysis`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L1076) |
| `analyze` | `analyze.blint` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.cve_bin_tool` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.grype` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.inventory` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.jvm` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.native` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.osv` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.packages` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.spotbugs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.syft` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `analyze` | `analyze.wasm` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| `index` | `index.observations` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L978) |
| `load` | `load.accepted_artifacts` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L836) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `artifact_scanner_io` | `analyze` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `artifact_security_acceptance` | `acceptance` | `appsec-review/artifact-security-analysis/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `artifact_security_observations` | `index` | `appsec-review/retrieval-index/2` | indexed | `observations` | `query_artifacts`, `query_precomputed` |
| `artifact_security_results` | `analyze` | `appsec-review/artifact-security-observation/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/acceptance/test_dependency_output_bounds.py::test_blint_reviews_production_dependency_binaries_but_not_build_only_ones` |
| integration | `tests/integration/job_artifact_security_analysis/test_artifact_security_graph.py`<br>`tests/integration/test_installer_record_scans.py`<br>`tests/integration/job_artifact_indexing/test_artifact_input_contracts.py` |
| live | None declared |
| unit | `tests/unit/job_artifact_security_analysis/test_artifact_outcomes.py`<br>`tests/unit/job_artifact_security_analysis/test_contract.py`<br>`tests/unit/job_artifact_security_analysis/test_formats.py`<br>`tests/unit/job_artifact_security_analysis/test_findings.py`<br>`tests/unit/job_artifact_security_analysis/test_scanners.py`<br>`tests/unit/job_artifact_security_analysis/test_job_graph.py`<br>`tests/unit/job_artifact_security_analysis/test_lead_promotion.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_artifact_indexing`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_artifact_security_analysis"]
  producer0["job_artifact_indexing"]
  input0["artifact_catalog"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_artifact_indexing"]
  input1["archive_members"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_artifact_indexing"]
  input2["artifact_relationships"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_artifact_indexing"]
  input3["artifact_index_summary"]
  input_schema3["appsec-review/artifact-indexing/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_language_build"]
  input4["topology_refinement_inputs"]
  input_schema4["appsec-review/build-topology-refinement/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_language_build"]
  input5["build_actions"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_language_build"]
  input6["jvm_build_actions"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_language_build"]
  input7["language_build_receipts"]
  input_schema7["appsec-review/language-build-handoff/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_language_build"]
  input8["build_workspaces"]
  input_schema8["application/octet-stream"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_catalog"]
  input9["target_artifact_inputs"]
  input_schema9["appsec-review/target-artifact-intake/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  output0["artifact_scanner_io"]
  output_schema0["appsec-review/container-execution/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["artifact_security_acceptance"]
  output_schema1["appsec-review/artifact-security-analysis/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["artifact_security_observations"]
  output_schema2["appsec-review/retrieval-index/2"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["artifact_security_results"]
  output_schema3["appsec-review/artifact-security-observation/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

Source: [handler graph](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py),
[format readers](../../src/appsec_review/jobs/job_artifact_security_analysis/formats.py),
[scanner adapters](../../src/appsec_review/jobs/job_artifact_security_analysis/scanners.py) and
[record splitting](../../src/appsec_review/jobs/job_artifact_security_analysis/findings.py).
Generated task/tool bindings remain [T-147](../TODO.md); the following follows executed handlers.

### `load`

1. Resolve `job_language_build` and `job_artifact_indexing` outputs through `Job.consumes`
   (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`, `ctx.sqlite_inputs(...)`, `ctx.dir_inputs(...)`)
   from `jobs/<upstream>/*/current/out/<artifact>/`. Require matching build and snapshot
   identities before reading artifact bytes.
2. Verify each receipt artifact and derive its canonical artifact identity. Reject platform
   content entering the customer-artifact contract. Deduplicate build artifacts by retained
   path/hash, not by filename alone.
3. Validate target-intake provenance against consumed `job_target_catalog` outputs, unknown
   scope/delivery policy and immutable artifact backing, reading bound upstream JSON artifacts
   with size and SHA-256 checks and normalizing structured `appsec-review/producer-gap/1` records
   alongside legacy strings (`gap_text`). Preserve producer and delivery reasons; no artifacts is a
   named gap. This is a declared [input-contract read](../architecture/job-input-contracts.md),
   not a scan of arbitrary workspace files.

### `analyze`

1. For each capability, apply artifact delivery/scope policy and classify verified bytes.
   Partition declared scanner input support before launch. Unsupported inputs are `SKIPPED_NA`;
   policy exclusions remain scope dispositions. Configured-disabled Grype runs nothing and
   records unavailable vulnerability coverage.
2. For installer-record scanners, select a verified installer record once and relate covered
   installed-package anchors to it. Avoid repeated package scans where that record supplies
   coverage; preserve dev-package omissions, incomplete record scans and unreported Syft anchors.
3. Fingerprint each selected artifact/capability using accepted artifact/build/index identities,
   classification, delivery policy, scanner/tool releases and settings. Reuse only eligible
   within-attempt checkpoints with verified raw and native references.
4. Run inventory/native/JVM/package/Wasm built-ins as bounded byte readers. Archive inspection
   enforces member, expanded-byte, member-byte, ratio and path policy without executing members.
   The helper checks an explicitly supplied depth, but current callers use depth zero and do
   not recurse into nested archives; the depth setting does not establish nested coverage.
   Native/JVM header facts do not substitute for scanner rules; Wasm parsing does not supply a
   feature-policy verdict.
5. Otherwise invoke the pinned SpotBugs, blint, Syft, Grype, OSV or cve-bin-tool adapter. Resolve the executed
   tool identity before fingerprinting and reject identity disagreement afterward. Preserve
   timeout, exit, precondition and parser failures; OSV's documented unsupported-input result is
   a skip, not a clean vulnerability match.
   The default-enabled `tools.enable_cve_bin_tool` lane verifies the immutable derived database,
   exact tool release and source NVD snapshot under `data/third-party/`. It mounts the database
   read-only and uses `--offline --update never`, disables network data sources except the
   retained NVD rows, and disables version/validation checks. Exit 1 means CVEs matched, not
   execution failure. Version-string matches are advisory leads, never proof that a vulnerable
   path executes.
6. Bound stdout/stderr, diagnostic tails and exact parser input independently. Retain native output,
   execution receipt (`out/artifact_scanner_io/`) and supported native report references, writing
   per-scan observation documents under `out/artifact_security_results/`
   (`appsec-review/artifact-security-observation/1`). Missing provenance, malformed output,
   truncated parser/report data or absent blint per-binary output yields reasons; oversized parser
   input cannot remain usable observations. Execution-safety may stop before fallback publication.

### `index`

1. Split each scan into a summary and bounded native findings or built-in risk candidates.
   Package configuration matches and ELF header/segment indicators retain unknown severity,
   redacted evidence and explicit assessment gaps. They are investigation candidates, not
   adjudicated vulnerabilities; inventory alone is not a finding. Record truncation and
   incomplete scan outcomes.
2. Validate exact [native-result provenance](../architecture/job-interchange.md).
   Index artifact and observation entities with `OBSERVED_AT` edges to artifacts, not invented
   source locations. Installer-record findings also reference verified matching package anchors.
3. Fingerprint and write the SQLite observations shard under `out/artifact_security_observations/`
   from immutable result artifacts, normalized summaries/findings and gaps, and parser/normalizer
   identities. Equal input fingerprints do not authorize reuse of different result content or
   changed coverage.

### `acceptance`

1. Write `accepted-analysis.json` under `out/artifact_security_acceptance/`
   (`appsec-review/artifact-security-analysis/1`, consumed downstream via `Artifact` resolution in
   `load_accepted_artifact_security_analysis`) with upstream attempt identities, artifact count,
   scan-result count, finding-record count, capability dispositions, installer-record coverage,
   and reasons.
2. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_artifact_security_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`. Distinguish `observation_count` (scan results) from
   individual indexed finding records; any retained reason yields `COMPLETED_WITH_GAPS`.

## Dataflow

```mermaid
flowchart LR
  accepted["jobs/{job_language_build,job_artifact_indexing,job_target_catalog}/*/current/out/"] --> job["job_artifact_security_analysis"]
  job --> select["load.accepted_artifacts + scope / format selection"]
  select --> builtins["analyze: bounded format readers"]
  select --> scanners["analyze: pinned scanner adapters"]
  scanners --> raw["out/artifact_scanner_io/ + out/artifact_security_results/"]
  raw --> split["index.observations -> out/artifact_security_observations/"]
  builtins --> split
  split --> publish["acceptance.publish_handoff -> out/artifact_security_acceptance/"]
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  select -. "disabled / delivery unknown / no artifacts" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  scanners -. "blocked / failed / truncated / missing provenance" .-> gaps
  builtins -. "unsupported / archive bounds" .-> gaps
  gaps --> current
  accepted -. "changed identity" .-> stop["integrity exception"]
```

## Gaps

The handler streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl` via
`ctx.record_gap(...)`; [interchange](../architecture/job-interchange.md) maps legacy reason strings
to `producer_reported_gap` (`retryable: false`). Non-retryable does not mean advisory.

- Input absent/failed: no target/produced artifacts, inherited build/index gaps, missing scanner
  executor or offline vulnerability-data prerequisites. Unknown delivery is a coverage limitation,
  not proof that the artifact is irrelevant.
- Present but unsupported: native symbol/import/loader/hardening facts requiring pinned tooling,
  JVM security rules beyond header inspection, Wasm policy requiring a validator, unsupported
  capability/format combinations and package vulnerability matching requiring scanner/data.
  Declared unsupported scanner inputs remain separate skip decisions.
- Coverage missing: disabled Grype or cve-bin-tool; archive member/count/byte/expansion/path/depth restrictions,
  malformed or truncated archive/header/Wasm input; diagnostic/parser/report/finding bounds;
  no exact parser input or verified execution receipt; missing blint analysis; Grype dev-only
  installer packages, incomplete installer-record scans and Syft anchors not reported.
- Tooling failure: unavailable image/tool, timeout, nonaccepted exit, parse/assembly failure or
  incompatible output. Received diagnostics remain bounded retained artifacts.
- Accepted provenance/hash mismatch, scope-policy violation, changed executed tool identity or
  unexpected native report reference raises `FrameworkIntegrityError`; it is not successful
  gap publication.

For a walk, verify each actual cause and its lost capability against the user-approved expected
list. Broader produced-artifact Grype optimization and acceptance obligations are tracked in
[T-010](../TODO.md), not a blanket approval for package omissions.

## Acceptance

1. **A. Inputs:** Match consumed `job_language_build`, `job_artifact_indexing` and
   `job_target_catalog` `current` attempt bindings and artifact hashes, origins and canonical
   identities. Reconcile selected/skipped scope dispositions and installer-record anchor mappings.
2. **B. Independent comparison:** Count verified artifacts and scanner launches independently.
   Compare retained native SpotBugs/blint/Grype/OSV/cve-bin-tool results with summary and finding-record counts
   and selectors; compare Syft name/version pairs with verified package anchors. Independently
   check archive member counts and one artifact-to-observation edge; do not require a source span
   for artifact-native findings.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records by code and
   retained reason; reconcile limits, disabled/unsupported scans, failed receipts, unknown delivery
   and installer omissions with raw evidence and the approved expected list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with artifact identities, scan/finding counts and capability coverage. No live scan or acceptance
   is claimed by this documentation.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_artifact_security_analysis/default/current` as a whole when its
`<16 KB` `status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256`, `input_identity`, and upstream `current` attempt bindings match. Topological
`--restart-from-job` unlinks `current` on `job_artifact_security_analysis` and all transitive
descendants while keeping valid upstream `*/current` symlinks and historical `attempt_<NNNN>`
directories intact; a rerun executes every artifact and capability scan in a fresh
`jobs/job_artifact_security_analysis/default/attempt_<NNNN>/` directory, seals it read-only
(`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.

Shared whole-job admission, [image pins](image-pin-verification.md), [signing](signing.md),
[retrieval composition](../architecture/python-and-retrieval.md),
[job-local operational tuning](job-tuning.md) and [artifact-security-analysis](artifact-security-analysis.md#tuning-and-whole-job-recovery-job_artifact_security_analysis) remain separate boundaries.
Language/applicability metadata incompleteness remains [T-157](../TODO.md).
