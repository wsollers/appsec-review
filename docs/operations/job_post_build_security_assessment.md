---
title: "post_build_security_assessment"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_post_build_security_assessment"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# post_build_security_assessment

## Purpose

Relate accepted build commands and produced binary metadata to deterministic hardening checks,
then optionally ask a bounded model to explain evidence-backed concerns. This answers which
protections were requested or observed for a particular build family and artifact, not whether a
binary is exploitable or the source is secure. Unknown, unsupported and family-inapplicable checks
are not passes; model validation labels remain observations rather than final security findings.

<!-- generated:begin job=job_post_build_security_assessment -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

post_build_security_assessment

Job: `job_post_build_security_assessment`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `deterministic` | `deterministic.native_units` | 1 | `cpp_analysis` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1223) |
| `index` | `index.native_units` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1223) |
| `inference` | `inference.native_units` | 1 | `cpp_analysis` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1223) |
| `inspection` | `inspection.native_units` | 1 | `cpp_analysis` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1223) |
| `load` | `load.accepted_cpp_build` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1178) |
| `provenance` | `provenance.native_units` | 1 | `cpp_analysis` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1223) |
| `publication` | `publication.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L2445) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | current_out | required | reject |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_project_build` | `image_build_streams` | `text/plain` | current_out | optional | gap |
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
| `build_security` | `index` | `appsec-review/retrieval-index/2` | indexed | `build_security` | `query_build_security` |
| `build_security_documents` | `publication` | `appsec-review/post-build-security-assessment/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "model": {
    "enabled": false,
    "max_input_tokens": 32000,
    "max_output_tokens": 8000,
    "model": "claude-haiku-5-5",
    "provider": "claude-cli",
    "reasoning": "medium",
    "retries": 1,
    "timeout_seconds": 120
  }
}
```

- Role: [build_security_assessor](../generated/guidance.md#roles-build_security_assessor).
- Persona: [build_supply_chain](../generated/guidance.md#personas-build_supply_chain).
- Task prompt: `post_build_security_assessment`.
- Runtime skill: [post-build-security-assessment](../generated/guidance.md#runtime_skills-post-build-security-assessment).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_post_build_security_assessment/test_post_build_jobrunner.py` |
| live | `tests/live/test_post_build_security_live.py` |
| unit | `tests/unit/job_post_build_security_assessment/test_audit_semantics.py`<br>`tests/unit/job_post_build_security_assessment/test_contract.py`<br>`tests/unit/job_post_build_security_assessment/test_hardening.py`<br>`tests/unit/job_post_build_security_assessment/test_assessment.py`<br>`tests/unit/job_post_build_security_assessment/test_binary_inspection.py`<br>`tests/unit/job_post_build_security_assessment/test_handlers.py`<br>`tests/test_family_binary_assessment.py`<br>`tests/orchestration/dagster/test_post_build_security.py`<br>`tests/unit/job_post_build_security_assessment/test_compaction_and_gaps.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_post_build_security_assessment"]
  producer0["job_build_environment_analysis"]
  input0["build_environment"]
  input_schema0["appsec-review/build-environment-analysis/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_cpp_compiled_analysis"]
  input1["cpp_build_graph"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_cpp_compiled_analysis"]
  input2["clang_ast"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_cpp_compiled_analysis"]
  input3["llvm_ir"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_cpp_compiled_analysis"]
  input4["infer_observations"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_cpp_compiled_analysis"]
  input5["binary_symbols"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_cpp_compiled_analysis"]
  input6["cpp_blocked_branches"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_cpp_compiled_analysis"]
  input7["cpp_plan_and_summary"]
  input_schema7["appsec-review/cpp-compiled-analysis/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_cpp_compiled_analysis"]
  input8["cpp_case_material"]
  input_schema8["application/octet-stream"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_language_build"]
  input9["topology_refinement_inputs"]
  input_schema9["appsec-review/build-topology-refinement/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_language_build"]
  input10["build_actions"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_language_build"]
  input11["jvm_build_actions"]
  input_schema11["appsec-review/retrieval-index/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_language_build"]
  input12["language_build_receipts"]
  input_schema12["appsec-review/language-build-handoff/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_language_build"]
  input13["build_workspaces"]
  input_schema13["application/octet-stream"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_project_build"]
  input14["topology_refinement_inputs"]
  input_schema14["appsec-review/build-topology-refinement/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_project_build"]
  input15["project_build_dispatch"]
  input_schema15["appsec-review/project-build-dispatch/3"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_project_build"]
  input16["probe_workspaces"]
  input_schema16["application/octet-stream"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_project_build"]
  input17["image_build_streams"]
  input_schema17["text/plain"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_target_analysis_plan"]
  input18["planning_feedback_cache"]
  input_schema18["appsec-review/target-analysis-proposal/3"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_target_analysis_plan"]
  input19["analysis_plan"]
  input_schema19["appsec-review/retrieval-index/2"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_target_analysis_plan"]
  input20["analysis_plan_documents"]
  input_schema20["appsec-review/target-analysis-plan/1"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_target_catalog"]
  input21["target_artifact_inputs"]
  input_schema21["appsec-review/target-artifact-intake/1"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_target_catalog"]
  input22["source_files"]
  input_schema22["appsec-review/retrieval-index/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_target_catalog"]
  input23["declaration_symbols"]
  input_schema23["appsec-review/retrieval-index/2"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_target_catalog"]
  input24["components"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_target_catalog"]
  input25["target_documents"]
  input_schema25["appsec-review/retrieval-index/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_target_catalog"]
  input26["build_units"]
  input_schema26["appsec-review/retrieval-index/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_target_catalog"]
  input27["catalog_documents"]
  input_schema27["appsec-review/target-catalog/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  output0["build_security"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["build_security_documents"]
  output_schema1["appsec-review/post-build-security-assessment/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->

## Process

Source: [handler graph](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py),
[inspection/rules/inference validation](../../src/appsec_review/jobs/job_post_build_security_assessment/assessment.py)
and [family expectations](../../src/appsec_review/jobs/job_post_build_security_assessment/hardening.py).
The job reads binaries as bytes; it does not execute them or launch a new native build.

### `load`

1. Resolve declared `Job.consumes` `Artifact`s from `job_cpp_compiled_analysis`,
   `job_project_build`, `job_build_environment_analysis`, `job_target_analysis_plan`, and
   `job_target_catalog` via `ctx.inputs(...)`, `ctx.read_json_inputs(...)`, and
   `ctx.sqlite_inputs(...)` (`mode=ro&immutable=1`) under `jobs/<upstream>/*/current/out/<artifact>/`;
   require the current target snapshot and retain successful catalogs and unavailable cases
   separately.
2. When `job_language_build` outputs (`LANGUAGE_BUILD_RECEIPTS`, `BUILD_WORKSPACES` zero-copy
   `kind="dir"` clumps, and family documents) exist under
   `jobs/job_language_build/*/current/out/`, add successful non-native family cases with native
   binary artifacts or wheel members, excluding native-component cases already covered by the
   C/C++ lane. Exclude managed PE assemblies from native AOT expectations. A native unit that was
   built successfully in a Windows container is also a case. It is judged on its produced binaries
   only and replaces the unfinished C/C++-lane case of the same unit. If it has no binary, the gap is
   `<unit>: the Windows build succeeded but no binary was available to inspect`.
3. Missing `job_language_build` outputs are recorded as a named load gap; that means non-native
   family coverage was not inspected, not that no such binary exists.

### `provenance`

1. Process sorted cases independently. Not-applicable and blocked cases still write hash-bound
   empty provenance documents so later stages can bind absence without inventing evidence.
2. For native cases, prefer accepted protected compile commands; otherwise read retained compile
   and link rows. Preserve missing exact argv, linker/archiver capture, per-action environment,
   execution receipt and timing/exit facts as reasons.
3. Keep protected raw commands separate from sanitized searchable argv. Normalize action/toolchain
   facts and declared/discovered inputs; distinguish action-level timing from whole-build fallback.
4. Verify cataloged artifact bytes, then inspect supported candidates directly in the sealed
   upstream `BUILD_WORKSPACES` / `PROBE_WORKSPACES` directory clumps within the local size policy.
   Keep rejected catalog paths excluded from discovery. Resolve outputs and inputs against captured
   cwd and the workspace-to-case mapping; require a unique full-path producer. Never join by
   basename/suffix or guess cwd from `link.txt`. Retain missing/ambiguous attribution; only
   resolved paths produce exact indexed relations.
5. For family cases, verify receipt artifacts and extract only bounded selected binary members
   of wheels into attempt-owned paths, retaining archive/member identity. No captured native actions
   means family hardening expectations, not fabricated C flags.

### `inspection`

1. Inspect retained artifacts using bounded ELF, PE/COFF, Mach-O, archive and other format readers.
   Preserve unsupported or malformed formats and missing semantic decoding. Recheck the inspected
   hash against provenance. Oversized artifacts publish uniform unsupported records, not an index
   exception. Recognize Mach-O magic before COFF suffix fallback. Incomplete ELF tables name the
   omission and leave unavailable protection/symbol/debug absence unknown.
2. Join bounded retained native nm/readelf records by binary hash where available; do not invoke
   those tools again here. Missing pinned ELF observation remains a gap.
3. Publish `binary-inspections.json` with inspected counts, raw binary hashes, parser identity,
   extracted facts and reasons, and run [`peelf_dissection.py`](../../src/appsec_review/jobs/job_post_build_security_assessment/peelf_dissection.py)
   (`tool-exe-viewer` `peelf_viewer` v1.1.0 in `--headless` mode under `--network none`) over
   first-party binaries to capture `--clr`, `--rtti`, `--trace-to` (`peelf_trace/1`), and
   `--dissect` (`peelf_dissection/1` stack frame bytes, stack canaries, local buffer frame offsets,
   and CFG guard summaries). At most 8 binaries are dissected per case, those with symbol files
   beside them first; dissection stops after 8 failures and names the gap. A retained file is not
   proof every binary property was decoded.

### `deterministic`

1. Evaluate supported compiler/flag and binary-format rules with action/artifact evidence IDs.
   Flag-driven native/mixed cases differ from no-compile-action family cases. Supported aliases and
   direct compiler wrappers retain classification; unresolved tool identities remain gaps.
   Evaluate options in order, including disabling overrides and macro undefines; unexpanded
   response files (including linker-forwarded `-Wl,@file` and `-Xlinker @file`) leave posture
   unknown and retain a provenance gap. Unknown ELF classification cannot establish that linked
   protections are inapplicable: PIE/RELRO/NOW stay unknown until applicability can be resolved.
   Link mismatches require a unique producing linker/driver
   for that artifact, and linked-output/architecture applicability (high-entropy VA is PE32+ only).
2. Use documented family expectations where applicable. Required protections are tested against
   observed facts; not-offered or undocumented family defaults yield not-applicable with rationale,
   not a pass. Missing applicable facts yield unknown.
3. Publish `deterministic-results.json` with pass/fail/unknown/not-applicable counts and rule version.
   Applicable unknown checks add a reason; a failing check is a judgment, not a tooling gap by itself.

### `inference`

1. Assemble registered guidance and compact the structured request via `_compact_inference_request`
   and Python-local `WireCodec` (`A*` = `build_action_id`, `CU*` = `compile_unit_id`,
   `B*` = `artifact_id`, `S*` = `sha256`, reconstituted before validation) over normalized actions,
   inspected/dissected artifacts, deterministic checks and admitted evidence IDs, recording raw
   versus submitted topology counts and routing structured compaction omissions into unit/case gaps
   while keeping target/raw command text outside the worker's authority.
2. For a not-applicable case, publish zero-call results. For no actions/artifacts, an over-budget
   request, disabled model or absent injected client, publish zero-call results with reasons.
3. Otherwise run bounded inference/retries. Supply and enforce the closed response shape with
   explicit `schema` and `observations`, no unknown/error fields, and non-coerced claim types.
   Require the selected deterministic check's complete resolving evidence set; resolve supplied
   compile-unit/artifact aliases only for their own subject and retain the resolved scope.
   Reject unusable observations. Malformed proposals exhaust bounded retries to a named gap.
4. Label accepted observations confirmed for a failing related check, refuted for a passing check,
   otherwise unvalidated. This is the validator's deterministic-check comparison, not independent
   proof of every sentence in the model's claim. Publish request/guidance/model identities,
   call counts, rejections and `inference-results.json`.

### `index`

1. Verify all four stage documents against their references and in-memory results. Bind their
   content hashes, protected commands, binary hashes, tool identities, rule/parser/normalizer,
   family selection, model settings/guidance and target/upstream identities into the shard fingerprint.
2. Write `BUILD_SECURITY` (`appsec-review/retrieval-index/2`) SQLite shards into
   `jobs/job_post_build_security_assessment/<instance>/attempt_<NNNN>/out/build_security/` with
   actions, compile units, artifacts, archive members, loader dependencies, first-party
   `peelf_dissection/1` `BINARY_FUNCTION` (`asr:binary_function:<sha256>`) entities, deterministic
   checks and validated model observations.
3. Add source/compile/link/dependency and observed-at relationships only where this producer resolves
   endpoints. Preserve per-case coverage reasons. Loader dependency names are not verified resolved
   package versions, and model observation counts are not finding counts.

### `publication`

1. Write `index-manifest.json` and `post-build-security-summary.json` into
   `out/build_security_documents/` with case/shard counts and rule/parser/normalizer identities.
2. Stream unit and case `appsec-review/producer-gap/1` records (including load-only family gaps and
   structured compaction/inspection reasons) to `gaps.jsonl`, seal `attempt_<NNNN>` read-only
   (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`), and atomically
   flip `jobs/job_post_build_security_assessment/<instance>/current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  cpp["job_cpp_compiled_analysis / compiled catalogs + shards"] --> job["job_post_build_security_assessment"]
  family["job_language_build / BUILD_WORKSPACES + LANGUAGE_BUILD_RECEIPTS"] --> job
  job --> provenance["provenance.native_units: protected + sanitized commands"]
  provenance --> inspect["inspection.native_units: bounded binary facts + headless tool-exe-viewer peelf_dissection/1"]
  inspect --> checks["deterministic.native_units"]
  provenance --> checks
  provenance --> compact["inference._compact_inference_request + WireCodec (A*/CU*/B*/S*)"]
  inspect --> compact
  checks --> compact
  compact --> model["inference.native_units: optional bounded proposals"]
  model --> index["index.native_units: out/build_security/*.sqlite (+ BINARY_FUNCTION)"]
  provenance --> index
  inspect --> index
  checks --> index
  index --> publish["publication.publish_handoff"]
  publish --> out["current/out/build_security_documents/ + status.json + gaps.jsonl"]
  provenance -. "missing capture / attribution / artifact" .-> gaps["unit / case gaps"]
  inspect -. "unsupported / malformed / incomplete decoding" .-> gaps
  compact -. "structured compaction gaps" .-> gaps
  model -. "disabled / unavailable / bounded / rejected" .-> gaps
  job -. "missing language-build outputs" .-> gaps
  gaps --> publish
```

## Gaps

Producer text reasons are streamed to `gaps.jsonl` as `appsec-review/producer-gap/1` records
(`producer_reported_gap`, default non-retryable metadata under
[job interchange](../architecture/job-interchange.md); non-retryable is not advisory).

- Input absent/failed: unavailable compiled catalog, missing `job_language_build` outputs, missing
  compile/link/action execution provenance, no parseable argv, absent per-action environment or
  timing/exit data, missing/changed cataloged artifacts and unresolved producing actions.
- Present but unsupported: unsupported format, LLVM bitcode semantic decoding, link-map dialect,
  COFF symbol/directive semantics, detailed Mach-O decoding, PE load-configuration protection
  details and empty/unsupported archive member table.
- Coverage missing: wheel member/count/byte limits, binary inspection bounds, unresolved ELF
  dynamic strings, unavailable/truncated PE directories, missing/invalid retained nm/readelf output,
  applicable unknown deterministic checks and bounded model input.
- Tooling/model failure: archive read or malformed binary parsing, failed binary dissection,
  disabled/unavailable inference,
  no build evidence to assess, exhausted model retries and rejected observations.

The [provenance code](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py)
records some changed artifact identities as reasons and omits those artifacts rather than raising.
By contrast, upstream `Artifact` schema/integrity mismatches and invalid required internal stage
files raise before `current` is updated. No gap is automatically expected for a particular walk.

## Acceptance

1. **A. Inputs:** Compare resolved `jobs/job_cpp_compiled_analysis/*/current/out/` and
   `jobs/job_language_build/*/current/out/` `Artifact` digests, catalog/source/binary hashes,
   protected-command references and wheel-member provenance. Confirm managed PE and native-component
   routing, and account for load-only family coverage loss.
2. **B. Independent comparison:** Independently inspect sanitized flags against protected argv
   without copying secrets; compare binary header/protection facts to retained tool-native output
   or a separate format inspection. Recalculate deterministic status counts by family and verify
   model evidence IDs, related check and validation label. Count unresolved artifact/action links.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records across all stages, not
   just `post-build-security-summary.json`. Reconcile parser/tool/model limitations and unknown
   checks with exact inputs and the walk's approved expected list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with action/binary/check identities, family decisions, model provenance and coverage under
   `jobs/job_post_build_security_assessment/*/current/out/`. No live binary/model acceptance is
   asserted here.

## Resume and invalidation

Each instance runs as an atomic whole-job attempt inside a fresh
`jobs/job_post_build_security_assessment/<instance>/attempt_<NNNN>/` directory without salvaging
per-case unit receipts from prior attempts. Content-addressed shard fingerprints
([assessment.py](../../src/appsec_review/jobs/job_post_build_security_assessment/assessment.py))
bind protected commands, binary contents, tool identities, parser/normalizer/rule versions, model
and guidance identities, verified provenance/inspection/deterministic/inference documents, family
selection, complete model settings and target snapshot before sealing `attempt_<NNNN>` read-only
(`chmod a-w`) and atomically flipping `current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_post_build_security_assessment` or an upstream build/analysis
producer invokes `prepare_topological_restart`, unlinking `current` on
`job_post_build_security_assessment` and transitive descendants while preserving historical
`attempt_<NNNN>` directories for forensics and keeping valid upstream `*/current` symlinks intact.
Generated task/dataset binding and applicability limitations remain [T-147](../TODO.md) and
[T-157](../TODO.md). See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [retrieval](../architecture/python-and-retrieval.md),
[image pins](image-pin-verification.md), [signing](signing.md),
[job-local operational tuning](job-tuning.md) and
[post-build-security-assessment](post-build-security-assessment.md).
## Model usage

The [build security assessor role](../generated/guidance.md#roles-build_security_assessor) interprets
the supplied deterministic checks and build evidence; the
[build supply-chain persona](../generated/guidance.md#personas-build_supply_chain) focuses that
interpretation on provenance, build flags and delivered binary properties. Neither can change a
check's deterministic result or authorize new builds, scans or source reads. Disabled/unavailable
inference leaves deterministic assessment intact but incomplete inferential coverage explicit.

The real request and evidence validator are in the
[inference handler](../../src/appsec_review/jobs/job_post_build_security_assessment/job.py#L1793)
and [validation helper](../../src/appsec_review/jobs/job_post_build_security_assessment/assessment.py#L1687).
Hash-pinned assembly follows [worker contracts](../architecture/worker-prompt-contracts.md#publication-and-compatibility)
and [guidance selection](../architecture/guidance-procedures.md#selection-and-provenance);
budgets, models and retries stay in central configuration.
