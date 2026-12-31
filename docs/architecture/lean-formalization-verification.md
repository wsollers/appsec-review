---
title: "Lean formalization and forked finding verification"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_claim_intake", "job_lean_coverage_indexing", "job_lean_determination", "job_lean_fact_proof", "job_lean_finding_verification", "job_lean_formalization", "job_lean_history", "job_lean_model_generation", "job_lean_proposition_freeze", "job_lean_round_record", "job_lean_statement_check"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Lean formalization and forked finding verification

![Lean formalization and forked finding verification flow](../assets/lean-verification-flow.svg)

`appsec-review` integrates offline Lean 4 theorem proving and counterexample checking through two
non-halting `review_graph` producers backed by `src/appsec_review/lean/`:

1. **[`job_lean_formalization`](../operations/job_lean_formalization.md)** (`TargetAccess.CHECKOUT`,
   `workers = 2`): runs asynchronously off the critical indexing path immediately after
   [`job_target_catalog`](../operations/job_target_catalog.md). When a target snapshot contains a
   Lean Lake formalization package (by default `formalization/LEAN`), it deterministically verifies
   `check-sources.sh` SHA-256 source-excerpt digests in Python, parses `coverage.md` and
   `components.md` into a structured scope and fidelity map, replays `lake build`, `leanchecker`,
   `#print axioms`, and negative-control checks inside the offline `tool-lean` container, and
   publishes a sealed `.olean`/`.ilean` build cache (`lean_build_cache`) alongside
   `appsec-review/lean-formalization-coverage/1` and `appsec-review/lean-formalization-summary/1`.
   Targets without `formalization/` complete cleanly as `NOT_APPLICABLE` with zero container
   overhead.
2. **[`job_lean_finding_verification`](../operations/job_lean_finding_verification.md)**
   (`TargetAccess.ACCEPTED_EVIDENCE`, `workers = 2`): forks candidate and adjudicated findings from
   [`job_inference_security_review`](../operations/job_inference_security_review.md) in parallel
   with [`job_remediation_planning`](../operations/remediation.md), intersects affected files and
   line ranges against `lean_formalization_coverage`, formulates bounded Lean 4 obligations through
   specialized worker `lean_obligation_writer` under the global 3-attempt
   [LLM response contract](llm-response-remediation.md), checks each obligation in `tool-lean`
   against the sealed target `.olean` + Mathlib cache, and supplies kernel-checked counterexample
   witnesses and epistemically qualified safety proofs to
   [`job_poc_generation`](../operations/job_poc_generation.md),
   [`job_dossier_publication`](../operations/job_dossier_publication.md),
   [`job_final_publication_gate`](../operations/final-report.md),
   [`job_final_report_publication`](../operations/job_final_report_publication.md), and
   [`job_detailed_finding_report`](../operations/job_detailed_finding_report.md).

The operator diagram above is generated deterministically via
[`scripts/render-lean-verification-flow.py`](../../scripts/render-lean-verification-flow.py) using
`appsec_review.threat_model.layout.layout_dfd`. For build, pinning, configuration, and
troubleshooting commands, see the
[Lean operations runbook](../operations/lean-formalization-verification.md). Historical pre-buildout
explorations remain archived under [`docs/formal-verification/`](../formal-verification/sast-to-lean-and-proof-directed-fuzzing.md).

## Optional model generation (`job_lean_model_generation`)

[Model generation](../operations/job_lean_model_generation.md) is off by default. It compiles the
accepted C or C++ build to unoptimized LLVM IR, translates the functions a component contract names,
and checks that every model compiles in Lean. The translator is in `src/appsec_review/lean/extract/`.
The job adds this run's snapshot to the contract and compares every model and assumption with the
previous round through `upkeep.py`.

## Optional claim intake (`job_lean_claim_intake`)

[Claim intake](../operations/job_lean_claim_intake.md) is off by default. It turns supplied lists,
SARIF files, the run's own findings and the claims of earlier rounds into one claim set. It runs no
prover and gives no verdict. The rules live in `src/appsec_review/lean/determination/`:

- `intake.py` reads each format, and `run_claims.py` in the finding verification job reads the run's
  findings.
- `upkeep.py` follows earlier claims to the current function inventory, with the same rules the
  planner uses later.
- `continuity.py` matches new reports to followed claims. When it can't show that two are the same,
  it keeps both and says so.
- `source_search.py` looks for definitions of code that is no longer compiled, because the inventory
  can't tell excluded code from deleted code.

## Optional statement freezing (`job_lean_proposition_freeze`)

[Statement freezing](../operations/job_lean_proposition_freeze.md) is off by default. For each claim, a
model chooses a template, a function and expressions, without seeing any opinion about the finding.
`mapping.py` and `render.py` in `src/appsec_review/lean/determination/` turn the choice into Lean, so
the model never writes Lean itself. The job publishes a statement only if it compiles, and it never
searches for a proof or a counterexample. A claim without a statement gets an `undecided` result that
gives the reason. `upkeep.py` decides which statements from earlier rounds stay unchanged.

## Optional statement check (`job_lean_statement_check`)

[The statement check](../operations/job_lean_statement_check.md) is off by default. Before any proof
search, a separate model session answers one question about each frozen statement and one about each
assumption it relies on. Only `yes` lets a later result count. The files in
`src/appsec_review/jobs/job_lean_statement_check/` split the work:

- `sources.py` chooses the source lines to show and lists what did not fit.
- `questions.py` builds the questions. An assumption shared by several findings gives one question.
- `asking.py` makes the model call, and `answers.py` keeps earlier answers that still hold.
- `job.py` runs this for a review, and `src/appsec_review/lean/statement_check_cli.py` for
  `appsec-review lean check-statement`. Both send the same requests.

## Optional proofs of facts about objects (`job_lean_fact_proof`)

[The fact proof job](../operations/job_lean_fact_proof.md) is off by default. It proves what the code keeps
true about its objects, once for all claims that rest on it. It is separate because it can take many hours
and must not be repeated when the decisions are. `facts.py` in
`src/appsec_review/jobs/job_lean_fact_proof/` does the work with the proof search of the next job, and hands
over the facts and the lemmas about functions that compiled.

## Optional determination (`job_lean_determination`)

[The determination job](../operations/job_lean_determination.md) is off by default. It gives each claim
one result: `refuted`, `confirmed`, `code_removed` or `undecided`. The rules are in
`src/appsec_review/lean/determination/acceptance.py`. The files in
`src/appsec_review/jobs/job_lean_determination/` split the work:

- `inputs.py` reads the claims, statements, checks, models and earlier rounds, and plans what to keep.
- `stage.py` holds what both jobs share: settings, tools, time limit and publishing.
- `lemmas.py` hands lemmas about functions from the fact proof job to this one.
- `decide.py` takes each claim through the search for a failing input and then the proof search.
- `proving.py` asks a model for proofs in small pieces and gives each one to the proof checker. The model
  never sees where a claim came from or what another tool said about it. `pieces.py` makes a Lean module of
  each piece and keeps those that compile.
- `outcome.py` builds the results and applies the acceptance rules to each one.
- `measure.py` and `records.py` keep the time, Lean time and model use of every step.

## Optional round record (`job_lean_round_record`)

[The round record](../operations/job_lean_round_record.md) is off by default. It saves a finished run, so
that a later run can keep what still holds after a code change. It has no agent and decides nothing. The
formats and their checks live in `src/appsec_review/lean/determination/`:

- `bundle.py` saves and loads the round of one contract. Every file is checked by its hash.
- `run_record.py` saves the claims that no round has, lists all rounds of the run, and checks that every
  claim is in exactly one of them and that none of the earlier run is missing.
- `upkeep.py` compares a saved round with the new code and says what to keep, check again or redo. The
  earlier jobs of the next run use it.

`assemble.py` in the job decides which round each claim belongs to.

## Decisions in the reports

`job_final_report_publication` and `job_detailed_finding_report` read the saved run and
[show each finding with its decision](../operations/job_final_report_publication.md#lean-decisions).
Neither runs Lean or a model. The work is split so that each part can be tested without a run:

- `reporting/suite/lean_determination.py` turns the run record and its bundles into one checked list, with
  one decision for each finding. It fails if a finding is lost, doubled or changed.
- `reporting/suite/lean_determination_pages.py` builds the page from that list, and
  `reporting/linked_page.py` writes it as Markdown and HTML with the same content and links.
- `reporting/suite/library_advisories.py` words the answer for each library. The report does not read the
  dependency job yet, so the answer is that the lookup was not read (T-5291).
- `reporting/lean_marks.py` adds the marks to a copy of a report. The renderers read the copy. The report
  itself, and with it the JSON and SARIF, is never changed.
- `jobs/lean_decisions.py` connects these to the inputs of the two jobs.

## Optional coverage index (`job_lean_coverage_indexing`)

[The index job](../operations/job_lean_coverage_indexing.md) is off by default. It runs after the other
Lean jobs and writes one SQLite lookup of what they published, next to what the shipped programs
contain. It proves nothing, and nothing that decides or reviews findings can read it.

- `src/appsec_review/private_index.py` says who may read it, answers everyone else as if it did not
  exist, and logs their requests.
- `src/appsec_review/lean/coverage/records.py` reads the Lean artifacts. `binaries.py` and `placement.py`
  find each function in the built files.
- `functions.py` builds the rows about functions, and `findings.py` and `decisions.py` the rows about
  findings.
- `query.py` answers `query_lean_coverage`, and `report.py` writes the separate file of each report job.

To index another artifact, add it to `CONSUMES` in the job and read it in `records.py` or `decisions.py`.

## Optional metadata branch (`job_lean_history`)

[Declaration history](../operations/job_lean_history.md) is a separate, disabled-by-default
leaf. `TargetAccess.ACCEPTED_EVIDENCE` allows only the declared baseline summary and coverage
as upstream artifacts. The other input is a typed contract in the frozen configuration.
There is no target, compiled cache, model or container input. The job records canonical JSON
digests of the two same-run documents and copies the package audit separately from owner
assertions. It does not infer dependencies from Lean or treat an audit as evidence of an
external premise.

`lean/history.py` orders the authored dependency graph before hashing. Each digest includes the
declaration and revision, sorted reference lists, complete referenced assumption records,
dependency digests, package and toolchain, matched law summary and sorted fingerprints of
linked excerpt metadata. Run IDs, unrelated laws, package-wide counts and previous digests do
not enter the per-declaration hash. Only metadata covered by these inputs can invalidate it.
The baseline provides no declaration-level proof identity; owners must revise the submission
for unobserved changes. Missing takes precedence over stale, then unknown, then current.
The [report schema](../schemas/lean/lean-history.schema.json) has no source verdict.

## 1. Baseline formalization verification (`job_lean_formalization`)

Targets that maintain a first-party or companion Lean 4 study under `formalization/` bind their
Lean definitions to source excerpts and explicit scope tables. `job_lean_formalization` validates
that package without trusting target scripts or executing target code:

- **Pure-Python `check-sources.sh` SHA-256 excerpt verification:** Target shell scripts are
  untrusted data and are never executed. `job_lean_formalization` parses pinned file paths, line
  windows, and expected SHA-256 digests declared in `formalization/check-sources.sh` (up to
  `max_source_excerpt_files = 512`) and computes SHA-256 digests directly over the immutable target
  snapshot in Python, recording `matched`, `mismatched`, and `missing_files` counts in
  `excerpt_checks`.
- **`coverage.md` and `components.md` scope and model-fidelity boundaries:** The parser extracts
  per-file coverage statuses (`Partial`, `Excluded`, `Unsupported`), modeled 1-based inclusive line
  ranges (`modeled_line_ranges`), named specification laws (`laws`), Lean module identifiers
  (`lean_modules`), and explicit model fidelity (`LeanModelFidelity` in
  [`src/appsec_review/lean/contracts.py`](../../src/appsec_review/lean/contracts.py)):
  - `whole_value_model`: every branch of the function's ordinary value transformation at the stated
    interface is represented in the Lean definition.
  - `projection`: the Lean model intentionally abstracts or omits branches, side effects, or struct
    fields outside the studied observation.
  - `unmodeled`: no behavioral Lean definition covers the file or interface (`Excluded` or
    `Unsupported`).
- **Offline kernel replay, axiom audit, and negative controls:** Inside `tool-lean`, the job runs
  `lake build` with `-DwarningAsError=true`, replays compiled `.olean` environments through fresh
  `leanchecker` (`require_leanchecker = true`), audits exported theorems via `#print axioms`
  (`parse_print_axioms`), and compiles up to `max_negative_controls = 32` negative-control modules. A
  negative control passes only if Lean accepts it and it uses no forbidden axiom or tactic.
  Any theorem depending on `FORBIDDEN_AXIOMS` (`sorryAx`, `Lean.ofReduceBool`,
  `Lean.trustCompiler`) fails the axiom audit; only `ALLOWED_STANDARD_AXIOMS` (`propext`,
  `Classical.choice`, `Quot.sound`) are permitted.
- **Sealed `.olean` cache publication:** On clean replay, compiled `.lake/build` `.olean` and
  `.ilean` artifacts are sealed read-only under `out/lean_build_cache/` (`kind = "dir"`,
  `disposition = "protected"`) so downstream `job_lean_finding_verification` checks individual
  obligations in seconds without recompiling the target package or Mathlib.

## 2. Forked finding verification DAG topology

```mermaid
flowchart LR
  cat["job_target_catalog"] --> form["job_lean_formalization (async off indexing path)"]
  form -. "Summary and coverage" .-> history["job_lean_history (opt-in)"]
  contract["Owner contract and prior digests"] --> history
  history --> metadata["Declaration metadata only"]
  isr["job_inference_security_review"] --> fork["job_lean_finding_verification"]
  build["job_cpp_compiled_analysis"] -. "Accepted build" .-> models
  isr -. "Findings" .-> intake["job_lean_claim_intake (opt-in)"]
  lists["Vulnerability lists and SARIF files"] --> intake
  models["job_lean_model_generation (opt-in)"] -. "Function inventory" .-> intake
  intake --> claims["Claims to decide, no verdicts"]
  claims --> freeze["job_lean_proposition_freeze (opt-in)"]
  models -. "Contract and models" .-> freeze
  freeze --> statements["Frozen statements, no proof search"]
  statements --> check["job_lean_statement_check (opt-in)"]
  models -. "Contract and models" .-> check
  check --> answers["Yes, no or cannot tell, for each statement and assumption"]
  statements --> factproof["job_lean_fact_proof (opt-in)"]
  answers --> factproof
  models -. "Contract and models" .-> factproof
  comparison["job_lean_correspondence (opt-in)"] -. "Model comparison" .-> factproof
  factproof --> determine["job_lean_determination (opt-in)"]
  statements --> determine
  answers --> determine
  determine --> decisions["One result for each claim"]
  decisions --> saved["job_lean_round_record (opt-in)"]
  saved -. "Settings of a later run" .-> models
  decisions --> coverage["job_lean_coverage_indexing (opt-in)"]
  models -. "Models and assumptions" .-> coverage
  comparison -. "Model comparison" .-> coverage
  form --> fork
  isr --> rem["job_remediation_planning -> job_remediation_validation"]
  isr --> poc["job_poc_generation"]
  fork -. "optional=True witnesses & verdicts" .-> poc
  fork -. "optional=True results & witnesses" .-> dos["job_dossier_publication"]
  poc --> dos
  rem --> dos
  dos --> gate["job_final_publication_gate"]
  fork -. "optional=True summary & results" .-> gate
  gate --> rep["job_final_report_publication"]
  gate --> dfr["job_detailed_finding_report"]
  fork -. "optional=True formal context" .-> rep
  fork -. "optional=True formal context" .-> dfr
  coverage -. "Separate file, not in the report" .-> rep
  coverage -. "Separate file, not in the report" .-> dfr
```

- **Zero critical-path stall on indexing:** `job_lean_formalization` depends on `job_target_catalog`
  and runs concurrently with build, static, CodeQL, and indexing jobs rather than blocking
  [`job_review_data_indexing`](../operations/job_review_data_indexing.md).
- **Post-review fork and pre-gate join:** Once `job_inference_security_review` seals
  `scores_and_findings`, `claim_ledger`, and `independent_club_verification`,
  `job_lean_finding_verification` forks candidate and adjudicated findings in parallel with
  `job_remediation_planning`. Corroborated witnesses (`lean_finding_witnesses`) enrich
  `job_poc_generation` briefs with concrete parameter bindings, while verdicts and proofs join into
  developer dossiers, the certification gate, executive/workbench reports, and detailed finding
  reports.

## 3. Sound epistemic classification (no false refutations)

A theorem proved over an incomplete abstraction or drifted source excerpt must never silently
dismiss a real vulnerability in compiled code. `job_lean_finding_verification` classifies every
candidate (`appsec-review/lean-finding-result/1`) across three orthogonal axes—`verdict`,
`proof_strength`, and `correspondence_status`:

| `verdict` (`LeanVerdict`) | `proof_strength` | `correspondence_status` | Required kernel & correspondence conditions | Downstream effect |
| --- | --- | --- | --- | --- |
| `corroborated_by_counterexample` | `COUNTEREXAMPLE_CHECKED` | `EXCERPT_SHA256_VERIFIED` or `SOURCE_CORRESPONDENCE_ASSUMED` | `tool-lean` + `leanchecker` verified a `counterexample_witness` (`∃ x, Admitted x ∧ ¬Meets x ...` or `decide`-checked concrete violation) with zero `sorryAx`. | Corroborates the finding and exports concrete `witness_bindings` (`appsec-review/lean-counterexample-witness/1`) to `job_poc_generation`, dossiers, and reports. |
| `refuted_by_proof` | `SOURCE_PROPERTY_PROVEN` | `EXCERPT_SHA256_VERIFIED` | `tool-lean` + `leanchecker` verified a `safety_theorem` over a `whole_value_model` symbol whose `check-sources.sh` SHA-256 excerpt matches the target bytes, using only `propext` / `Classical.choice` / `Quot.sound` and **none** of `FORBIDDEN_SAFETY_PROOF_TACTICS` (`native_decide`, `bv_decide`, `sorry`, `admit`, `axiom `). | Supplies kernel-verified source-property refutation evidence to dossiers, gate context, and report summaries without mutating upstream R5 ledger history. |
| `model_proven_correspondence_assumed` | `MODEL_PROVEN` | `SOURCE_CORRESPONDENCE_ASSUMED` or `EXCERPT_MISMATCH` | Kernel-checked theorem holds over a `projection` model or drifted excerpt where equivalence to native source depends on unverified abstraction assumptions. | Recorded as qualified model context only; **never** refutes or downgrades a source finding. |
| `unmodeled_scope` | `NONE` | `UNMODELED` | Affected files or line spans are `Excluded`, `Unsupported`, or outside modeled spans in `lean_formalization_coverage`. | Passed through unchanged without refutation or false assurance. |
| `inconclusive` | `NONE` | Any | Obligation formulation declined (`insufficient_specification`), Lean compilation/tactic check failed, heartbeat/timeout cap expired, or `tool-lean` was unavailable. | Passed through unchanged; operational faults also stream `appsec-review/producer-gap/1` records. |

Rejecting `native_decide` and `bv_decide` on safety proofs keeps the Lean-to-C compiler and native
LRAT/evaluator code out of the proof trusted computing base, matching `#print axioms` enforcement
against `Lean.ofReduceBool` and `Lean.trustCompiler`.

## 4. Mathematical specification framing and 3-attempt response remediation

When a candidate's affected file and line range intersect a `Partial` modeled entry in
`lean_formalization_coverage` (`max_candidates = "all"`, `max_excerpt_lines = 240`,
`max_lean_module_bytes = 65536`), `job_lean_finding_verification` dispatches specialized worker
`lean_obligation_writer` (`pipeline/prompt-fragments/roles/lean_obligation_writer.md` + runtime
skill `lean-finding-verification`, `metadata.audience: runtime-worker`):

- **Mathematical specification framing:** Prompts frame the task strictly as formal specification
  correspondence—testing whether an input satisfying `Admitted` can violate a specification
  predicate (`counterexample_witness`) or whether the modeled definition universally satisfies the
  invariant (`safety_theorem`)—using `<untrusted_target_data_...>` boundary tags and zero
  exploit-generation or target-execution instructions.
- **Closed `ResponseContract` and enum meanings:** Each request embeds
  `appsec-review/llm-response-contract/1` compiled by
  [`response_contract.py`](../../src/appsec_review/inference/response_contract.py) for schema
  `appsec-review/lean-obligation-proposal/1`, including closed JSON skeletons, per-token semantic
  meanings from [`enum_meanings.py`](../../src/appsec_review/inference/enum_meanings.py) for
  `disposition` (`formulated`, `unmodeled_scope`, `insufficient_specification`) and
  `obligation_kind` (`counterexample_witness`, `safety_theorem`, `none`), and relational invariants
  (`disposition == "formulated" <=> obligation_kind != "none"` and valid `declaration_name` /
  `lean_source` presence).
- **3-attempt validation remediation:** Malformed JSON, closed-schema violations, unknown enum
  tokens, or relational mismatches enter the bounded `[turn_limits].response_remediation_attempts = 3`
  in-place repair loop ([LLM response remediation](llm-response-remediation.md)) before recording a
  degraded `inconclusive` candidate outcome.

## 5. Offline `tool-lean` container and hard resource caps

`containers/tools/lean/` packages Lean `4.37.1` (`lean-4.37.1-linux.tar.zst`), `lean4checker`, and
pre-compiled Lean stdlib + Mathlib `.olean`/`.ilean` caches under `/opt/lean-cache` on the
digest-pinned Ubuntu 24.04 base (`USER 10001:10001`).

- **Catalog registration:** Declared in [`containers/catalog.toml`](../../containers/catalog.toml)
  as `id = "tool-lean"`, `tag = "appsec-review/tool-lean:4.37.1"`, `state = "enabled"`,
  `kind = "tool"`, and `manual = true`. Marking `manual = true` preserves `job_image_pin_verification`
  compatibility on hosts that have not yet provisioned `tool-lean`, while binding the exact local
  digest via `host-pins.toml` once built and pinned.
- **Where Lean runs:** `job_lean_formalization` and `job_lean_finding_verification` use a container on the
  review host, or the server fleet if `APPSEC_REVIEW_LEAN_FLEET` names its client folder. The opt-in jobs that
  model the target's code run Lean only on the fleet, with no fallback to local Docker (`FleetExecutor` in
  `src/appsec_review/lean/fleet.py`; see [Where Lean runs](../../containers/tools/lean/README.md#where-lean-runs)).
- **Hard per-container isolation (`LeanContainerRunner` in `src/appsec_review/lean/runner.py`):**

| Boundary | Enforced value | Purpose |
| --- | --- | --- |
| Network & filesystem | `--network none`, `--read-only`, writable `/scratch` + `/tmp` tmpfs | Prevents external fetches, Lake cache downloads (`LAKE_NO_CACHE=true`), and rootfs mutation |
| CPU & threads | `--cpus 2`, `LEAN_NUM_THREADS=2`, job `workers = 2` | Prevents elaboration storms from starving parallel CodeQL, build, or inference workers |
| Memory & swap | `--memory 4g`, `--memory-swap 4g`, Lean `-M 3072` | Caps Lean internal heap at 3 GiB inside a swap-disabled 4 GiB cgroup ceiling |
| Heartbeats & warnings | `-T 200000`, `-DwarningAsError=true`, `--pids-limit 256` | Bounds tactic search deterministically and rejects warning-bearing declarations |
| Wall-clock timeout | `300s` (`job_lean_formalization`), `300s` (`job_lean_finding_verification`, the shared timeout `quick_tool`) | Terminates runaway container invocations cleanly (`timeout` / exit `124`) |

## 6. Three-layer non-halting fault barrier

Formal verification is high-assurance enrichment and must **never** abort or block an end-to-end
security review when a target lacks Lean files, `tool-lean` is unprovisioned, or a tactic hits OOM
or timeout. `src/appsec_review/lean/fault_barrier.py` and `runner.py` enforce three independent
containment layers:

1. **Layer 1 — Ephemeral container process isolation (`LeanContainerRunner.execute`):** Every
   `lake`, `lean`, and `leanchecker` command executes in its own container: on the review host via
   `ContainerExecutor`, or on a fleet server via `FleetExecutor` if `APPSEC_REVIEW_LEAN_FLEET` is set.
   The opt-in jobs always use the fleet. Container OOM kills (`exit 137`), timeouts (`exit 124`), nonzero exits,
   `ImageUnavailableError`, and `SignatureVerificationError` return normalized, non-raising
   `LeanCommandOutcome` values (`oom`, `timeout`, `nonzero_exit`, `image_unavailable`,
   `execution_error`) without harming the Dagster or CLI Python worker process. A fleet
   that is not set up or cannot be reached is `execution_error`.
2. **Layer 2 — Unit and job catch-all wrappers (`fault_barrier.py`):** `safe_item_call`,
   `wrap_non_halting_unit` (with `.salvage_degraded` hook), and `wrap_non_halting_job` (paired with
   `strict_gaps = False`) catch every `Exception`—re-raising only `KeyboardInterrupt` and
   `SystemExit`—stream a bounded `appsec-review/producer-gap/1` entry via `JobContext.record_gap`,
   write schema-valid degraded fallback JSON payloads, seal `attempt_<NNNN>` read-only, flip
   `current -> attempt_<NNNN>`, and return `ProducerStatus.COMPLETED_WITH_GAPS` (never `FAILED`).
3. **Layer 3 — Optional artifact contracts and schema-preserving consumer joins:** All eight Lean
   `Artifact` declarations in [`src/appsec_review/jobs/artifacts.py`](../../src/appsec_review/jobs/artifacts.py)
   set `optional = True`. Downstream consumers (`src/appsec_review/lean/consumer.py`) join
   `SUCCEEDED`, `NOT_APPLICABLE`, `COMPLETED_WITH_GAPS`, or disabled states cleanly without
   modifying the pinned `appsec-review/final-publication-gate/2` or `appsec-review/final-report/4`
   JSON schema digests.
