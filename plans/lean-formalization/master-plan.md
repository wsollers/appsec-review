# Lean Formalization, Forked Finding Verification & Full Documentation Plan

## 1. Objective & Scope

Add Lean 4 formalization verification and forked candidate finding verification to `appsec-review`
while preserving live-host safety, strict CPU/memory isolation, and non-halting fault containment,
and roll all repository documentation, user/developer guides, job dossiers, and `layout_dfd` SVG
diagrams forward cleanly.

## 2. Numbered Architectural Decisions

1. **Two Semantic Producer Jobs (`51 -> 53` registered jobs; `49 -> 51` `review_graph` jobs):**
   - `job_lean_formalization` (`TargetAccess.CHECKOUT`, `workers = 2`, `ASYNC_NON_INDEXED_JOBS`
     member): runs asynchronously off the critical indexing path right after `job_target_catalog`.
     When no `formalization/` Lake package exists in the target snapshot, publishes schema-valid
     `NOT_APPLICABLE` summaries with zero overhead. When `formalization/` exists, deterministically
     parses and verifies `formalization/check-sources.sh` SHA-256 source excerpt digests in Python
     (never executing target shell scripts), parses `formalization/coverage.md` and
     `formalization/components.md` into structured per-file coverage (`Partial` / `Excluded` /
     `Unsupported`), laws, and Whole-Value vs. Projection boundaries, compiles and replays the
     Lean package inside offline `tool-lean` (`lake build` + `leanchecker` + `#print axioms` audit
     rejecting `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler` + negative-control checks), and
     publishes the sealed `.olean` cache (`LEAN_BUILD_CACHE`) plus coverage and summary JSONs.
   - `job_lean_finding_verification` (`TargetAccess.ACCEPTED_EVIDENCE`, `workers = 2`,
     `POST_GATHER_JOBS` member): forks candidate and adjudicated findings from
     `job_inference_security_review` (`SCORES_AND_FINDINGS`, `CLAIM_LEDGER`,
     `INDEPENDENT_CLUB_VERIFICATION`) alongside `job_remediation_planning`, intersects affected
     source files/spans with `LEAN_FORMALIZATION_COVERAGE`, formulates mathematical specification /
     property-negation obligations via specialized worker `lean_obligation_writer` (3-attempt
     response remediation + closed enum meanings), checks each obligation in `tool-lean` against
     the pre-compiled target `.olean` + Mathlib cache (`lake env lean -DwarningAsError=true` +
     `leanchecker` + `#print axioms`), and feeds corroborating counterexample witnesses and
     refuting safety proofs into `job_poc_generation`, `job_dossier_publication`,
     `job_final_publication_gate`, `job_final_report_publication`, and
     `job_detailed_finding_report`.

2. **Sound Epistemic Classification (No False Refutations):**
   - `refuted_by_proof` + `SOURCE_PROPERTY_PROVEN` (`EXCERPT_SHA256_VERIFIED`): kernel-checked
     safety theorem (`0` `sorryAx`, standard Lean axioms only, no `native_decide`/`bv_decide`) on a
     Whole-Value-Modeled function whose `check-sources.sh` excerpt SHA-256 matches the target bytes.
   - `model_proven_correspondence_assumed` + `MODEL_PROVEN` (`SOURCE_CORRESPONDENCE_ASSUMED`):
     kernel-checked theorem over a partial projection or drifted excerpt where correspondence to
     compiled native code depends on unverified abstraction assumptions.
   - `corroborated_by_counterexample` + `COUNTEREXAMPLE_CHECKED`: kernel-checked specification
     negation (`∃ x, Admitted x ∧ ¬Meets x ...` or `decide`-verified concrete witness) with
     structured witness values reusable by `job_poc_generation`.
   - `unmodeled_scope` / `inconclusive`: findings touching `Excluded` or `Unsupported` files, lines
     outside modeled spans, or checks hitting timeouts/errors pass through without refutation.

3. **Offline `tool-lean` Container & Hard Resource Caps:**
   - `containers/tools/lean/` locks upstream Lean `4.37.1` (`lean-4.37.1-linux.tar.zst`),
     `lean4checker`, and pre-compiled Lean stdlib + Mathlib `.olean`/`.ilean` caches under
     `/opt/lean-cache` on the digest-pinned Ubuntu 24.04 base (`USER 10001:10001`).
   - Registered in `containers/catalog.toml` with `state = "enabled"`, `manual = true`, `kind = "tool"`
     and referenced by `tool_id = "tool-lean"` in job settings so `job_image_pin_verification` and
     `host-pins.toml` remain 100% compatible on hosts prior to manual `tool-lean` provisioning.
   - Every container execution enforces `--cpus 2`, `LEAN_NUM_THREADS=2`, `--memory 4g`,
     `--memory-swap 4g`, `--pids-limit 256`, `--network none`, `--read-only`, `/tmp` tmpfs, Lean
     `-M 3072` internal memory cap, `-T 200000` heartbeat cap, and `workers = 2`.

4. **3-Layer Non-Halting Fault Barrier:**
   - Layer 1: `docker run --rm` subprocess isolation via `ContainerExecutor` prevents Lean OOM
     (`exit 137`) or crashes from killing Dagster step subprocesses.
   - Layer 2: `wrap_non_halting_unit` + `wrap_non_halting_job` + `safe_item_call` (plus
     `.salvage_degraded` hooks and `strict_gaps=False`) catch every `Exception` (re-raising only
     `KeyboardInterrupt` / `SystemExit`), record `producer_gap` via `JobContext.record_gap`, write
     valid schema-compliant fallback JSON artifacts, seal read-only, flip `current -> attempt_<NNNN>`,
     and return `ProducerStatus.COMPLETED_WITH_GAPS` (never `FAILED`, never raising).
   - Layer 3: All 8 Lean `Artifact` declarations set `optional=True`, and downstream consumers
     gracefully join `SUCCEEDED`, `NOT_APPLICABLE`, `COMPLETED_WITH_GAPS`, or disabled states while
     leaving pinned `final-publication-gate` / `final-report` JSON schema digests untouched.

## 3. Parallel File-Disjoint Ownership Partition

- **Step 0 (Shared Contract — Manager):**
  - `plans/lean-formalization/master-plan.md`
  - `src/appsec_review/lean/{__init__.py,contracts.py,fault_barrier.py,runner.py}`
  - `src/appsec_review/jobs/artifacts.py`
  - `src/appsec_review/container_runtime/executor.py`
  - `docs/schemas/lean/*.schema.json`
- **Chunk 1 (`c1-container-lean`):**
  - `containers/tools/lean/*`, `containers/fixtures/lean/smoke.py`, `containers/catalog.toml`,
    `containers/README.md`, `docs/reviews/container-migration.md`,
    `tests/unit/lean/test_lean_container_contract.py`
- **Chunk 2 (`c2-job-lean-formalization`):**
  - `src/appsec_review/jobs/job_lean_formalization/*`,
    `tests/unit/job_lean_formalization/*`
- **Chunk 3 (`c3-job-lean-finding-verification`):**
  - `src/appsec_review/jobs/job_lean_finding_verification/*`,
    `pipeline/prompt-fragments/roles/lean_obligation_writer.md`,
    `pipeline/skills/lean-finding-verification/SKILL.md`,
    `pipeline/guidance/registry.json`, `src/appsec_review/guidance/workers.py`,
    `src/appsec_review/inference/{enum_meanings.py,response_contract.py}`,
    `tests/unit/job_lean_finding_verification/*`
- **Chunk 4 (`c4-downstream-consumers`):**
  - `src/appsec_review/lean/consumer.py`,
    `src/appsec_review/jobs/job_poc_generation/{job.py,brief.py}`,
    `src/appsec_review/jobs/job_dossier_publication/job.py`,
    `src/appsec_review/reporting/dossiers.py`,
    `src/appsec_review/jobs/job_final_publication_gate/job.py`,
    `src/appsec_review/jobs/job_final_report_publication/{job.py,render.py}`,
    `src/appsec_review/jobs/job_detailed_finding_report/job.py`,
    `tests/unit/lean/test_downstream_lean_join.py`
- **Chunk 5 (`c5-diagrams-and-authored-docs`):**
  - `scripts/{render-lean-verification-flow.py,render-review-evidence-flow.py,render-review-pipeline.py}`,
    `docs/assets/{lean-verification-flow.svg,review-evidence-flow.svg,review-pipeline.svg}`,
    `docs/architecture/lean-formalization-verification.md`,
    `docs/operations/{lean-formalization-verification.md,job_lean_formalization.md,job_lean_finding_verification.md}`,
    `docs/formal-verification/*`,
    `README.md`, `docs/overview.md`, `docs/agent-reader.md`,
    `docs/user-guide.md`, `docs/user-guide.tex`, `docs/developer-guide.tex`
- **Wave 2 (Manager Integration & Generated Views):**
  - `src/appsec_review/runtime/registry.py`, `src/appsec_review/config/{loader.py,operational.py}`,
    `src/appsec_review/indexing/input_matrix.py`, `src/appsec_review/storage/validation_snapshot.py`,
    `appsec-review.toml`, `profiles/*.toml`, `tests/job-test-map.json`,
    `docs/docs-ledger.json`, `docs/docs-sync.json`, `scripts/generate-docs.sh`,
    `scripts/generate-job-dossiers.py`
