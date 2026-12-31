---
title: "Lean formalization baseline verification"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_formalization"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Lean formalization baseline verification

## Purpose

`job_lean_formalization` verifies a target repository's baseline Lean 4 Lake formalization package
(`formalization/LEAN` by default) asynchronously off the critical indexing path after
[`job_target_catalog`](job_target_catalog.md). When no `formalization/` package exists in the
pinned target snapshot, it completes immediately with `ProducerStatus.NOT_APPLICABLE` and publishes
schema-valid `not_applicable` summary and coverage documents with zero container launches. When a
formalization package is present, it verifies `check-sources.sh` SHA-256 source-excerpt digests in
pure Python (never executing target shell scripts), parses `coverage.md` and `components.md` into
structured per-file coverage and model-fidelity boundaries, replays `lake build`, `leanchecker`,
`#print axioms`, and negative-control checks inside offline `tool-lean` (`2 CPU`, `4 GiB` RAM,
`--network none`), and seals the compiled `.olean`/`.ilean` cache (`lean_build_cache`) for
downstream [`job_lean_finding_verification`](job_lean_finding_verification.md). See the
[architecture](../architecture/lean-formalization-verification.md) and
[operator runbook](lean-formalization-verification.md).

<!-- generated:begin job=job_lean_formalization -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Verify target Lean 4 formalization source excerpts, kernel replay, and axiom safety under offline 2-CPU / 4 GiB caps.

Job: `job_lean_formalization`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L1092) |
| `build` | `build.replay_and_audit` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L1092) |
| `discover` | `discover.formalization_package` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L1092) |
| `verify` | `verify.source_excerpts` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/lean/fault_barrier.py#L1092) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_build_cache` | `build` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_formalization_coverage` | `verify` | `appsec-review/lean-formalization-coverage/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_formalization_summary` | `acceptance` | `appsec-review/lean-formalization-summary/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_formalization_tool_io` | `build` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_formalization/test_lean_formalization.py`<br>`tests/unit/job_lean_formalization/test_fault_containment.py`<br>`tests/unit/lean/test_lean_container_contract.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_target_catalog`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_formalization"]
  producer0["job_review_intake"]
  input0["review_intake"]
  input_schema0["appsec-review/review-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_target_catalog"]
  input1["source_files"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_catalog"]
  input2["target_documents"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["components"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["catalog_documents"]
  input_schema4["appsec-review/target-catalog/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  output0["lean_build_cache"]
  output_schema0["application/octet-stream"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_formalization_coverage"]
  output_schema1["appsec-review/lean-formalization-coverage/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["lean_formalization_summary"]
  output_schema2["appsec-review/lean-formalization-summary/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_formalization_tool_io"]
  output_schema3["appsec-review/container-execution/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

### `discover`

1. In `discover.formalization_package`, inspect the target checkout for a Lake package: a regular
   `lakefile.toml` or `lakefile.lean` in `<formalization_subdir>/<lake_subdir>/`, otherwise directly
   in `<formalization_subdir>/`. `lean-toolchain` is recorded when present and is not required. The
   declared upstream inputs order and bind the job; its steps do not read them. A symlinked or
   escaping `formalization` directory and an unreadable lakefile are gaps, not "not applicable".
   `enabled = false` gives `NOT_APPLICABLE`. Invalid settings fall back to the defaults with a gap.
2. Record package metadata (`formalization_present`, `formalization_root`, `lake_package_dir`,
   `toolchain`, `package_name`, and Lake target `roots`) in the attempt step state, short-circuiting
   downstream container work cleanly when no `formalization/` package exists.

### `verify`

1. In `verify.source_excerpts`, parse `formalization/check-sources.sh` deterministically in Python
   (up to `max_source_excerpt_files = 512`), hash the referenced target line ranges/files directly
   with SHA-256, and record `matched`, `mismatched`, and `missing_files` counts without invoking
   `sh` or `bash` on target content.
2. Parse `formalization/coverage.md` and `formalization/components.md` into
   `out/lean_formalization_coverage/lean-formalization-coverage.json`
   (`appsec-review/lean-formalization-coverage/1`), classifying each file's `coverage_status`
   (`Partial`, `Excluded`, `Unsupported`), `model_fidelity` (`whole_value_model`, `projection`,
   `unmodeled`), `modeled_line_ranges`, `laws`, and `lean_modules` (or writing a `not_applicable`
   coverage document when `discover` found no package).

### `build`

1. In `build.replay_and_audit`, stage the formalization sources into an isolated attempt scratch
   workspace and execute `lake build` inside `tool-lean` (`LeanContainerRunner` with
   `--network none`, `--read-only`, `--cpus 2`, `LEAN_NUM_THREADS=2`, `--memory 4g`,
   `--memory-swap 4g`, `LAKE_NO_CACHE=true`). The copy is limited to 2,048 files, 8 MiB per file and
   64 MiB in total, and rejects symlinks. The axiom audit and the negative controls also run `lean`
   with `-DwarningAsError=true -M 3072 -T 200000`. Each command keeps its receipt, stdout and stderr
   under `out/lean_formalization_tool_io/` in `01_lake_build/`, `02_leanchecker/`,
   `03_axiom_audit/` and `04_negative_<nn>_<name>/`. A failed `lake build` ends the unit.
2. Replay built `.olean` modules through fresh `leanchecker` (`require_leanchecker = true`). Audit
   every exported `theorem` and `lemma` with `#print axioms`: any axiom other than `propext`,
   `Classical.choice` and `Quot.sound` fails the audit, and so does `native_decide` or `bv_decide` in
   the sources. Then check up to `max_negative_controls = 32` files in
   `<formalization_subdir>/counterexamples/*.lean`. Each one must compile and use no forbidden axiom
   or tactic.
3. When the build, `leanchecker`, the audit and all negative controls pass without a gap, copy the
   Lake package including `.lake/build` into `out/lean_build_cache/` so downstream obligation checks
   can reuse the compiled target modules offline.

### `acceptance`

1. In `acceptance.publish_handoff`, reconcile `excerpt_checks`, `build_verified`,
   `leanchecker_verified`, `axiom_audit`, `negative_controls`, and `cache_published` into
   `out/lean_formalization_summary/lean-formalization-summary.json` and validate against
   `appsec-review/lean-formalization-summary/1`. `cache_published` is true only when the summary is
   `verified`, so an excerpt mismatch makes it false even when the cache files exist.
2. Under the 3-layer non-halting fault barrier (`wrap_non_halting_unit`, `wrap_non_halting_job`,
   `strict_gaps = False`), convert any missing image, excerpt mismatch, build/replay failure,
   timeout, OOM (`exit 137`), or unexpected Python fault into bounded `appsec-review/producer-gap/1`
   records in `gaps.jsonl` and payload `status = "degraded"` (`ProducerStatus.COMPLETED_WITH_GAPS`),
   never raising to halt the review graph.
3. Flush `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), `fsync`,
   seal `attempt_<NNNN>` read-only (`chmod a-w`), and atomically flip
   `jobs/job_lean_formalization/default/current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  cat["job_target_catalog / source_files + catalog_documents"] --> job["job_lean_formalization"]
  job --> disc["discover.formalization_package"]
  disc --> cov["verify.source_excerpts -> out/lean_formalization_coverage/"]
  cov --> bld["build.replay_and_audit: offline tool-lean lake build + leanchecker + #print axioms"]
  bld --> cache["out/lean_build_cache/ (.olean/.ilean dir) + out/lean_formalization_tool_io/"]
  cache --> acc["acceptance.publish_handoff -> out/lean_formalization_summary/"]
  acc --> seal["chmod a-w + current -> attempt_<NNNN> + status.json + gaps.jsonl"]
  seal -. "optional=True" .-> fork["job_lean_finding_verification"]
  seal -. "Summary and coverage only" .-> history["job_lean_history (opt-in)"]
```

## Model usage

`job_lean_formalization` calls **no language model**. Source-excerpt SHA-256 verification,
`coverage.md` / `components.md` parsing, `lake build` compilation, `leanchecker` environment
replay, `#print axioms` verification, and negative-control checks are 100% deterministic.

## Gaps

All operational and verification degradations stream structured `appsec-review/producer-gap/1`
records to `gaps.jsonl` and resolve the instance to `ProducerStatus.COMPLETED_WITH_GAPS` (never
`FAILED`), while targets without `formalization/` resolve to `ProducerStatus.NOT_APPLICABLE` with
zero gaps:

- **Missing or unsigned `tool-lean` image:** `LeanContainerRunner` catches `ImageUnavailableError`
  and `SignatureVerificationError`, records gap code `producer_reported_gap`
  (`category = "image_unavailable"`, text `lake build failed (image_unavailable): …`), sets `cache_published = false`, and publishes a valid `degraded` summary.
- **Excerpt SHA-256 drift or missing source files:** Recorded in `excerpt_checks.mismatched` and
  `excerpt_checks.missing_files` with per-file `excerpt_verified = false` in
  `lean_formalization_coverage`, preventing downstream safety theorems on drifted files from
  claiming `SOURCE_PROPERTY_PROVEN`. Each is also a gap, as are unreadable `check` lines and entries
  over `max_source_excerpt_files`.
- **Compilation, `leanchecker`, negative-control, or forbidden-axiom failures:** Nonzero `lake` or
  `leanchecker` exits, a negative control that does not compile or uses a forbidden axiom or tactic,
  and forbidden axioms (for example `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`) mark
  `status = "degraded"` and record explicit gaps.
- **Resource ceiling exhaustion:** The time limit is the tool's own 600 seconds in
  [`tool.toml`](../../containers/tools/lean/tool.toml); this job does not pass
  `command_timeout_seconds` to the container. Container timeouts (`exit 124`) or 4 GiB memory-cap OOM kills
  (`exit 137`) stay isolated inside `docker run --rm` and record bounded gap diagnostics alongside
  their container execution receipts.

## Acceptance

1. **A. Inputs:** Verify consumed `job_target_catalog` `current` attempt bindings, frozen
   `LeanFormalizationSettings` bounds, pinned target snapshot SHA-256, and—when `formalization/` is
   present—the host's pinned `tool-lean` image digest in `host-pins.toml`. Confirm no target shell
   script (`check-sources.sh`) was executed.
2. **B. Independent comparison:** Independently recompute SHA-256 digests for a sample of
   `check-sources.sh` excerpts, compare parsed `Partial` / `Excluded` / `Unsupported` rows and
   `whole_value_model` vs `projection` classifications against `coverage.md`, and cross-check
   `lean-formalization-summary.json` `axiom_audit` and `leanchecker_verified` flags against raw
   receipts under `out/lean_formalization_tool_io/`.
3. **C. Gaps:** Reconcile `gaps.jsonl` (`appsec-review/producer-gap/1`) and `summary.gaps` against
   the walk's confirmed expected-gaps list (for example unprovisioned manual `tool-lean` vs genuine
   formalization drift). Confirm `NOT_APPLICABLE` occurs only when no `formalization/` package
   exists, and that degraded runs never claim `verified`.
4. **D. Baseline:** Record the exact repository commit, target commit, resolved configuration hash,
   `tool-lean` image ID, and sealed `current/out/` artifact digests before comparing subsequent
   runs.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_lean_formalization/default/current` when `status.json`
(`SUCCEEDED`, `NOT_APPLICABLE`, or `COMPLETED_WITH_GAPS` as admitted by policy) matches
`source_fingerprint`, `job_config_sha256`, `input_identity`, and upstream `job_target_catalog`
`current` bindings. Running `--restart-from-job job_lean_formalization` unlinks `current` on
`job_lean_formalization`, `job_lean_finding_verification`, enabled
[`job_lean_history`](job_lean_history.md), and their transitive downstream
consumers while preserving upstream catalog/build/review outputs and historical `attempt_<NNNN>`
directories; the rerun rebuilds the entire formalization cleanly in a fresh `attempt_<NNNN>/`
directory without partial module salvage. See [recovery and repair](recovery-repair.md) and
[Lean operations](lean-formalization-verification.md).
