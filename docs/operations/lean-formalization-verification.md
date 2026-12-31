---
title: "Lean formalization verification operations"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_finding_verification", "job_lean_formalization", "job_lean_history"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Lean formalization verification operations

This runbook covers provisioning and pinning `tool-lean`, configuring
[`job_lean_formalization`](job_lean_formalization.md) and
[`job_lean_finding_verification`](job_lean_finding_verification.md), inspecting published
verification and witness artifacts, and troubleshooting `NOT_APPLICABLE` versus
`COMPLETED_WITH_GAPS` runs. For architectural design, epistemic verdict rules, and the 3-layer
non-halting fault barrier, see
[Lean formalization and forked finding verification](../architecture/lean-formalization-verification.md).

## 1. Provisioning, smoking, and pinning `tool-lean`

`tool-lean` (`appsec-review/tool-lean:4.37.1`) packages Lean `4.37.1`, `lean4checker`, and
pre-compiled Lean stdlib + Mathlib `.olean`/`.ilean` caches (`/opt/lean-cache`) on the pinned
Ubuntu 24.04 runtime base. In [`containers/catalog.toml`](../../containers/catalog.toml),
`tool-lean` is registered with `state = "enabled"`, `kind = "tool"`, and `manual = true`:

- `containers/build-all.sh build --all` skips `manual = true` entries unless `--include-manual` is
  supplied, so hosts without `tool-lean` pass [`job_image_pin_verification`](image-pin-verification.md)
  without error and degrade cleanly to `COMPLETED_WITH_GAPS` only if a target actually contains a
  `formalization/` Lake package.
- The two jobs run Lean in a container on the review host. If `APPSEC_REVIEW_LEAN_FLEET` names the folder
  that holds the fleet client, they run it on the server fleet instead, and the servers must hold the same
  image ID; see [Where Lean runs](../../containers/tools/lean/README.md#where-lean-runs).
- On hosts that run Lean formalization verification, build, smoke-test, pin, and (when image
  signing enforcement is enabled) sign `tool-lean` from the Linux/WSL checkout:

```bash
# 1. Fetch/verify hash-locked Lean 4.37.1 + Mathlib cache assets and build tool-lean offline
python3 containers/build.py build tool-lean
python3 containers/build.py smoke tool-lean
python3 containers/build.py security tool-lean

# 2. Record the local daemon's tool-lean image digest in host-pins.toml (including manual entries)
appsec-review update-image-pins --include-manual --write

# 3. Sign the pinned image when [signing] image_enforcement = "required" (see signing.md)
appsec-review signing sign-image appsec-review/tool-lean:4.37.1
```

If Dagster is running, reload the code location at an idle boundary (`python deploy/dagster/bin/lifecycle.py reload`)
so new runs pick up the updated `host-pins.toml` binding. Never copy `host-pins.toml` digests from
another host.

## 2. Central TOML configuration

Both jobs are enabled by default in `appsec-review.toml` and parsed fail-closed by
`LeanFormalizationSettings` and `LeanFindingVerificationSettings` in
[`src/appsec_review/lean/contracts.py`](../../src/appsec_review/lean/contracts.py).

### `[jobs.job_lean_formalization.settings]`

| Setting | Default | Allowed bounds | Operational meaning |
| --- | --- | --- | --- |
| `enabled` | `true` | `bool` | Enables baseline `formalization/` package verification in `wave1_review`. |
| `tool_id` | `"tool-lean"` | `tool-*` catalog ID | Catalog tool image executed by `LeanContainerRunner`. |
| `formalization_subdir` | `"formalization"` | relative dir | Target-relative directory holding `coverage.md`, `components.md`, and `check-sources.sh`. |
| `lake_subdir` | `"LEAN"` | relative dir | Subdirectory inside `formalization_subdir` containing `lakefile.lean` / `lakefile.toml` and `lean-toolchain`. |
| `workers` | `2` | `1..8` | Bounded intra-job concurrency. |
| `memory` / `memory_swap` | `"4g"` / `"4g"` | `<N>[mg]` | Hard Docker `--memory` and `--memory-swap` caps (equal values disable swap). |
| `lean_num_threads` | `2` | `1..8` | Exported as `LEAN_NUM_THREADS` alongside `--cpus 2`. |
| `lean_memory_mb` | `3072` | `256..16384` | Lean internal heap cap (`-M 3072`, in MiB) inside the 4 GiB container. |
| `lean_max_heartbeats` | `200000` | `1000..10000000` | Deterministic Lean heartbeat cap (`-T 200000`). |
| `command_timeout_seconds` | `300` | `1..3600` | Has no effect at present: the job reads it but does not pass it on. Each command gets the tool's own limit of 600 seconds (`containers/tools/lean/tool.toml`). |
| `max_source_excerpt_files` | `512` | `1..10000` | Maximum `check-sources.sh` excerpt entries verified in Python. |
| `max_negative_controls` | `32` | `1..512` | Maximum negative-control Lean modules checked. Each one must compile without a forbidden axiom or tactic; a control that does not is a `negative_control_failed` gap. |
| `require_leanchecker` | `true` | `bool` | Requires fresh `leanchecker` kernel environment replay on built `.olean` outputs. |

### `[jobs.job_lean_history.settings]`

Off by default. Keep baseline formalization enabled and submit explicit `assumptions` and
`declarations` in the central configuration. See the [history guide](job_lean_history.md) for
the contract, prior digest workflow and gap meanings. This job uses no Lean container and
cannot substitute external evidence for the package axiom audit.

### `[jobs.job_lean_finding_verification.settings]`

| Setting | Default | Allowed bounds | Operational meaning |
| --- | --- | --- | --- |
| `enabled` | `true` | `bool` | Enables forked candidate finding verification after `job_inference_security_review`. |
| `tool_id` | `"tool-lean"` | `tool-*` catalog ID | Catalog tool image used for obligation checking and `leanchecker` replay. |
| `workers` | `2` | `1..8` | Kernel checks (Lean containers) at the same time. |
| `formulation_workers` | `6` (`"auto"` in `copilot-dev`) | `1..16` or `"auto"` | Obligation writers at the same time. `"auto"` follows the [shared dispatcher](job-tuning.md#how-many-calls-and-workers-run-at-once). |
| `max_candidates` | `"all"` | `"all"` or a positive integer | Candidate/adjudicated findings evaluated per run; an integer leaves the rest recorded as waiting. |
| `max_excerpt_lines` | `240` | `1..1000` | Bounded source-excerpt window supplied to `lean_obligation_writer`. |
| `max_lean_module_bytes` | `65536` | `1..1048576` | Byte cap on each generated or read `.lean` module (`64 KiB`). |
| `memory` / `memory_swap` | `"4g"` / `"4g"` | `<N>[mg]` | Hard Docker `--memory` and `--memory-swap` caps. |
| `lean_num_threads` | `2` | `1..8` | `LEAN_NUM_THREADS` inside `tool-lean`. |
| `lean_memory_mb` | `3072` | `256..16384` | Lean `-M` internal heap limit in MiB. |
| `lean_max_heartbeats` | `200000` | `1000..10000000` | Lean `-T` tactic/elaboration heartbeat cap. |
| `command_timeout_seconds` | `"quick_tool"` (300) | a [shared timeout](job-tuning.md#shared-timeouts) or `1..7200` | Per-obligation `tool-lean` timeout in seconds. |
| `require_leanchecker` | `true` | `bool` | Replays compiled obligation `.olean` files through `leanchecker`. |
| `enable_model_formulation` | `true` | `bool` | Enables `lean_obligation_writer` LLM formulation (`false` restricts execution to deterministic checks). |
| `models.default` | `claude-sonnet-4-6` (`high`, `128k`/`16k`, `quick_model` = 900 s) | `LeanModelProfile` | Model profile for `lean_obligation_writer` (overridden per family in `profiles/*.toml`). |
| `retry.max_attempts` | `3` | `1..6` | Transport/output retry cap alongside `[turn_limits].response_remediation_attempts = 3`. |

To disable either job in a profile or local TOML config before starting a run, set
`[jobs.job_lean_formalization.settings] enabled = false` or
`[jobs.job_lean_finding_verification.settings] enabled = false`.

## 3. Inspecting published artifacts

All outputs seal read-only (`chmod a-w`) under `runs/<run_id>/jobs/<job_id>/default/current/out/`:

1. **Baseline formalization summary (`lean_formalization_summary`):**
   - Path: `runs/<run_id>/jobs/job_lean_formalization/default/current/out/lean_formalization_summary/lean-formalization-summary.json`
   - Schema: `appsec-review/lean-formalization-summary/1`
   - Key fields: `status` (`verified`, `not_applicable`, `degraded`), `excerpt_checks` (`total`,
     `matched`, `mismatched`, `missing_files`), `build_verified`, `leanchecker_verified`,
     `axiom_audit` (`passed`, `forbidden_axioms_found`, `declarations_audited`),
     `negative_controls`, `cache_published`, `counts`, and `gaps`.
2. **Source correspondence and coverage map (`lean_formalization_coverage`):**
   - Path: `runs/<run_id>/jobs/job_lean_formalization/default/current/out/lean_formalization_coverage/lean-formalization-coverage.json`
   - Schema: `appsec-review/lean-formalization-coverage/1`
   - Key fields: `files[]` (`path`, `coverage_status` in `Partial`/`Excluded`/`Unsupported`,
     `model_fidelity` in `whole_value_model`/`projection`/`unmodeled`, `excerpt_verified`,
     `expected_sha256`, `observed_sha256`, `modeled_line_ranges`, `laws`, `lean_modules`),
     `laws[]`, `whole_value_models[]`, and `projections[]`.
3. **Forked finding verification summary (`lean_finding_verification_summary`):**
   - Path: `runs/<run_id>/jobs/job_lean_finding_verification/default/current/out/lean_finding_verification_summary/lean-finding-verification-summary.json`
   - Schema: `appsec-review/lean-finding-verification-summary/1`
   - Key fields: `status` (`completed`, `not_applicable`, `degraded`), `formalization_status`,
     `counts` (`total_candidates`, `modeled_candidates`, `corroborated_count`,
     `refuted_source_proven_count`, `model_proven_assumed_count`, `unmodeled_count`,
     `inconclusive_count`, `witnesses_count`, `gaps_count`), and `items[]` with SHA-256 pointers to
     each per-claim result and counterexample witness.
4. **Per-finding verdicts and concrete counterexample witnesses (`lean_finding_results`, `lean_finding_witnesses`):**
   - Paths: `.../out/lean_finding_results/*.json` (`appsec-review/lean-finding-result/1`) and
     protected `.../out/lean_finding_witnesses/*.json` (`appsec-review/lean-counterexample-witness/1`).
   - Each witness retains `declaration_name`, `lean_modules`, `lean_source`, `axioms_used`,
     `witness_bindings` (`parameter`, `lean_value`, `concrete_summary`), and `expected_violation`
     consumed by [`job_poc_generation`](job_poc_generation.md) and [`job_dossier_publication`](job_dossier_publication.md).

Quick CLI inspection on a completed or active run:

```bash
python3 -m json.tool runs/<RUN_ID>/jobs/job_lean_formalization/default/current/out/lean_formalization_summary/lean-formalization-summary.json
python3 -m json.tool runs/<RUN_ID>/jobs/job_lean_finding_verification/default/current/out/lean_finding_verification_summary/lean-finding-verification-summary.json
appsec-review logs --run-id <RUN_ID> --job job_lean_finding_verification
```

### Interactive HTML Scorecard (`lean-verification-report.html`)

Artifact #6 of the interactive Job-Card HTML report suite (`key = "lean"`,
`src/appsec_review/reporting/suite/lean_verification.py`) renders a self-contained, offline HTML
scorecard (`lean-verification-report.html`) strictly read-only from any completed, mid-flight, or
pre-Lean historical run:

- **Executive KPI strip:** Run ID, target SHA, toolchain (`leanprover/lean4:v4.37.1`),
  `job_lean_formalization` and `job_lean_finding_verification` status badges (`SUCCEEDED`,
  `COMPLETED_WITH_GAPS`, `PENDING`, `NOT_APPLICABLE`), modeled file counts (`whole_value_model` vs.
  `projection`, `Excluded`, `Unsupported`), `check-sources.sh` SHA-256 excerpt pin counts,
  kernel-audited theorem counts, and per-verdict candidate counts (`COUNTEREXAMPLE_CHECKED`,
  `SOURCE_PROPERTY_PROVEN`, `MODEL_PROVEN`, `inconclusive`, `unmodeled_scope`).
- **Findings vs. formalization crossover & expansion ROI backlog:** Cross-tabulates `SAST`,
  `Hunt Club`, and `ISR Blind Hunt` findings against `formalization/coverage.md` fidelity tiers,
  formalized laws (`A–H`, `P1–P3`), and Lean kernel verdicts, and ranks unmodeled and
  `projection`-only target files by confirmed + critical/high finding density and PoC count.
- **Side-by-side per-finding Lean inspector & baseline audit:** Filterable expandable drawers pair
  each candidate's line-numbered target C++ source excerpt (resolved read-only from the run's
  `source_files` SQLite shard or snapshot) alongside the exact `.lean` obligation module, concrete
  counterexample witness bindings, `lean` / `leanchecker` / `#print axioms` output, the complete
  `check-sources.sh` SHA-256 pin table, `AxisSwap.lean` negative-control receipts, `--cpus 2 --memory 4g`
  container telemetry, and `truth_audit.py` parity verification.

```bash
# Render lean-verification-report.html (or the full 6-artifact suite) strictly read-only into --out:
python3 -m appsec_review.reporting suite --run <RUN_ID> --only lean --out runs/reports/<RUN_ID>-suite

# Cross-check rendered HTML against raw producer artifacts and text-integrity gates:
python3 -m appsec_review.reporting.suite.truth_audit --run runs/<RUN_ID> --render-dir runs/reports/<RUN_ID>-suite
```

## 4. Troubleshooting `NOT_APPLICABLE` vs `COMPLETED_WITH_GAPS`

Because of the 3-layer non-halting fault barrier, neither Lean job ever halts a review with
`FAILED`. Always inspect `current/status.json` and `current/gaps.jsonl` together:

| Observed `terminal_status` & payload `status` | Root cause | Operator action |
| --- | --- | --- |
| `NOT_APPLICABLE` (`status: "not_applicable"`) | Target checkout has no `formalization/` Lake directory (normal for targets without a Lean study). | None required; downstream jobs proceed cleanly with zero gaps. |
| `COMPLETED_WITH_GAPS` with `ImageUnavailableError` / `SignatureVerificationError` | Target has `formalization/`, but `tool-lean` is not built, pinned in `host-pins.toml`, or signed on this host. | Build, smoke, pin (`update-image-pins --include-manual --write`), and sign `tool-lean`, then run a targeted restart from `job_lean_formalization`. |
| `COMPLETED_WITH_GAPS` with "server fleet" in the gap text | `APPSEC_REVIEW_LEAN_FLEET` is set, but the check never ran: the fleet is down, no server has the pinned image, or a server did not apply the requested limits. The gap text names which. This says nothing about the proof. | Run `python3 "$APPSEC_REVIEW_LEAN_FLEET/fleet.py" status`, fix the named cause, then run a targeted restart from the affected Lean job. |
| `COMPLETED_WITH_GAPS` with `excerpt_checks.mismatched > 0` | Target C++/source file moved relative to `formalization/check-sources.sh` SHA-256 digests. | Drifted files automatically downgrade from `EXCERPT_SHA256_VERIFIED` to `EXCERPT_MISMATCH` (`MODEL_PROVEN` at most, never `SOURCE_PROPERTY_PROVEN`). Refresh the target's formalization study if correspondence is expected. |
| `COMPLETED_WITH_GAPS` with `forbidden_axioms_found` | A theorem depended on `sorryAx`, `Lean.ofReduceBool` (`bv_decide`), or `Lean.trustCompiler` (`native_decide`). | Replace `sorry`/`bv_decide`/`native_decide` with kernel-checked tactics (`simp`, `omega`, `bv_omega`, `decide`). |
| `COMPLETED_WITH_GAPS` with `oom` (`exit 137`) or `timeout` (`exit 124`) | Elaboration or tactic search exceeded `-M 3072` / `4g` memory or `-T 200000` / wall-clock timeout. | Inspect `out/lean_formalization_tool_io/` or `out/lean_verification_cells/` receipts; tune `lean_max_heartbeats` within typed bounds if justified; `command_timeout_seconds` helps only `job_lean_finding_verification`. |

### Targeted recovery without rerunning upstream analysis

After provisioning `tool-lean` or adjusting Lean operational bounds, re-execute only the Lean lane
and its downstream publication dependents ([recovery and repair](recovery-repair.md)):

```bash
# Preview topological reuse vs rerun decisions first (read-only):
appsec-review plan-repair --run-id <RUN_ID> --target targets/<name> \
  --restart-from-job job_lean_formalization

# Direct CLI targeted restart:
appsec-review resume --run-id <RUN_ID> --target targets/<name> \
  --restart-from-job job_lean_formalization

# Dagster parent-linked targeted restart (inspect with --dry-run first):
scripts/review-start.sh --run-id <RUN_ID> --parent-run-id <DAGSTER_UUID> \
  --restart-from-job job_lean_formalization --dry-run
```

If `job_lean_formalization` already succeeded (`status: "verified"`, `cache_published: true`) and
only forked obligation checking needs re-execution, pass `--restart-from-job job_lean_finding_verification`
instead so the sealed `lean_build_cache` and `job_inference_security_review` outputs are reused.
