---
title: "final_report_publication"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_final_report_publication"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# final_report_publication

## Purpose

Publish deterministic JSON, Markdown, HTML, primary executive PDF, and compact visual
`Candidate A`, `Candidate B`, and `Candidate C` executive report projections of the accepted final gate. The report
separates publishable confirmed findings, verification backlog, withheld packages, coverage and
completion limitations. It does not reassess vulnerabilities, upgrade assurance, resolve findings
from build checks or turn a publication status into permission to ship.

Markdown, HTML and PDF also show the certified
[`review_scope`](../architecture/filtered-issue-stream.md#what-the-reports-show): totals and excerpts of the
issues that weren't examined further, and how many OWASP controls have a result. If no control was assessed, they
say so. `final-report.json` and `findings.sarif` don't contain this.

With the [Lean coverage index](job_lean_coverage_indexing.md) switched on, the job also writes
`lean-coverage.json` with its totals, its gaps, and the jobs that asked for it without permission.
This file is not part of the report or of any export.

<!-- generated:begin job=job_final_report_publication -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

final_report_publication

Job: `job_final_report_publication`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_final_report_publication/job.py#L1099) |
| `load` | `load.accepted_gate` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_final_report_publication/job.py#L787) |
| `report` | `report.assemble` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_final_report_publication/job.py#L802) |
| `report` | `report.render` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_final_report_publication/job.py#L863) |
| `report` | `report.render_pdf` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_final_report_publication/job.py#L981) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_final_publication_gate` | `publication_gate_decisions` | `appsec-review/final-publication-gate/2` | current_out | required | reject |
| `job_lean_round_record` | `lean_run_record` | `appsec-review/lean-run-record/1` | current_out | optional | gap |
| `job_lean_round_record` | `lean_round_bundle` | `appsec-review/lean-round-bundle/1` | current_out | optional | gap |
| `job_lean_claim_intake` | `lean_claim_intake` | `appsec-review/lean-claim-intake/1` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | current_out | required | reject |
| `job_dependency_intelligence` | `native_advisory_lookup` | `appsec-review/native-advisory-lookup/1` | current_out | optional | gap |
| `job_lean_coverage_indexing` | `lean_coverage_index` | `appsec-review/artifact-file/1` | current_out | optional | gap |
| `job_lean_coverage_indexing` | `lean_coverage_manifest` | `appsec-review/lean-coverage-index/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `final_report_publications` | `acceptance` | `appsec-review/final-report/4` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `final_report_sarif` | `report` | `application/sarif+json;version=2.1.0` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `final_report_sarif_accounting` | `report` | `appsec-review/sarif-export-result/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_coverage` | `publish` | `appsec-review/lean-coverage-report/1` | artifact_only | Not indexed | Undeclared ([T-147](../TODO.md)) |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/test_final_report.py::test_report_json_is_schema_valid_and_contains_the_required_sections` |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/reporting/test_sarif_projection.py`<br>`tests/unit/reporting/test_sarif_export.py`<br>`tests/unit/job_final_report_publication/test_report_outcomes.py`<br>`tests/test_final_report.py::test_schemas_are_valid_draft_2020_12_with_the_final_report_id`<br>`tests/unit/job_final_report_publication/test_contract_and_settings.py`<br>`tests/unit/job_final_report_publication/test_job_units.py`<br>`tests/unit/job_final_report_publication/test_report_and_render.py`<br>`tests/unit/job_final_report_publication/test_report_custody.py`<br>`tests/unit/job_final_report_publication/test_lean_decisions.py`<br>`tests/unit/lean_determination/test_decision_report.py`<br>`tests/unit/lean_determination/test_determination_times.py`<br>`tests/unit/lean_determination/test_library_advisories.py`<br>`tests/unit/lean_determination/test_nothing_judged.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_final_publication_gate`, `job_lean_coverage_indexing`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_final_report_publication"]
  producer0["job_final_publication_gate"]
  input0["publication_gate_decisions"]
  input_schema0["appsec-review/final-publication-gate/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_lean_round_record"]
  input1["lean_run_record"]
  input_schema1["appsec-review/lean-run-record/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_lean_round_record"]
  input2["lean_round_bundle"]
  input_schema2["appsec-review/lean-round-bundle/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_lean_claim_intake"]
  input3["lean_claim_intake"]
  input_schema3["appsec-review/lean-claim-intake/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_dependency_intelligence"]
  input4["dependency_intelligence_handoff"]
  input_schema4["appsec-review/dependency-intelligence-handoff/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_dependency_intelligence"]
  input5["native_advisory_lookup"]
  input_schema5["appsec-review/native-advisory-lookup/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_lean_coverage_indexing"]
  input6["lean_coverage_index"]
  input_schema6["appsec-review/artifact-file/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_lean_coverage_indexing"]
  input7["lean_coverage_manifest"]
  input_schema7["appsec-review/lean-coverage-index/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  output0["final_report_publications"]
  output_schema0["appsec-review/final-report/4"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["final_report_sarif"]
  output_schema1["application/sarif+json;version=2.1.0"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["final_report_sarif_accounting"]
  output_schema2["appsec-review/sarif-export-result/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["lean_coverage"]
  output_schema3["appsec-review/lean-coverage-report/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_final_report_publication/job.py) uses the certified
[gate reader](../../src/appsec_review/jobs/job_final_publication_gate/verify.py),
[report projection](../../src/appsec_review/jobs/job_final_report_publication/report.py) and
[Markdown renderer](../../src/appsec_review/jobs/job_final_report_publication/render.py).

### `load`

1. In `load.accepted_gate`, resolve `publication_gate_decisions` (`job_final_publication_gate`)
   via `Job.consumes` (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   `jobs/job_final_publication_gate/*/current/out/` and require the bound gate document.
2. Verify its document and all certified bindings against the gate/review schemas. Retain gate
   artifact/document references, review status, package counts and binding count.
3. Fail on missing or changed accepted material; do not discover substitute attachments.

### `report`

1. In `report.assemble`, read the bound gate and verified configuration-profile identity.
   Build report sections from certified gate data without changing package state, scoring,
   independence, shipment or nonexecution assurance.
2. Validate the report schema and write `final-report.json` under `out/final_report_publications/`.
   Keep publishable findings, verification backlog and withheld records in separate sections. The
   same task writes `findings.sarif` and `sarif-export-result.json`, retaining export omissions and
   the gate's scoped gap records.
3. In `report.render`, render Markdown from that JSON and the gate-certified private format
   references using configured evidence/gap display bounds. Load only the gate-certified dossier
   JSON for executive HTML's bounded narratives, using the same projection as executive LaTeX.
   Add the issue lists and the OWASP statement from the certified `review_scope`.
   Require repeat rendering to produce identical text.
4. In `report.render_pdf`, render the executive LaTeX source with gate-bound dossiers and, when
   configured, invoke the pinned PDF tool. Unknown metrics remain N/A in the source; the receipt
   distinguishes rendered, disabled and failed outcomes.

Executive HTML/PDF use the [technical report presentation](final-report.md#the-executive-pdf):
compact summary, technical finding narratives, per-finding attack-path evidence/unknowns, separate
backlog/withheld packages, and coverage/provenance. The PDF's executive-only mounted skeleton uses
pageable prose/tables rather than the shared diagnostic renderer's cover and radar. Missing
source-resolved ordered calls, verified advisory linkage, CVSS vectors and date-pinned FIRST EPSS
are explicit unavailable states, never inferred from labels or filled with mockup data.
The separate telemetry report, scoring/adjudication policy, model settings and producer contracts
are unchanged. The three actual executive template files are hash-bound in its PDF receipt.

Optional SARIF enrichment is reported separately from completion gaps. The existing SARIF
properties bag holds `optional_capability_limitations`: at most one `codeFlows` and one `fixes`
limitation per supplied finding, each with `finding_id`, `capability` and a bounded reason
(300 characters maximum). The list is deterministic and covered by the SARIF hash and
publication's byte-for-byte reassembly. Removing its metadata fails publication verification.
The export-result schema and telemetry counters are unchanged: measured emitted-codeflow/fix
counts remain zero when none were exported, not counts of review failures.

Absent ordered traces, unavailable or unqualified fixes, absent exact patches and intentionally
redacted/truncated patch projections are optional limitations. Missing required validation/patch
bindings, ambiguous validation records, unsupported required patch formats, omitted whole finding records and real gate gaps
remain completion gaps; changed or incoherent bound material remains an integrity failure.
This is an explicit classification at the adapter, not a filter suppressing every omission-like
gap name. Qualified exact fixes still export with their original assurance.

The current report is `final-report/4` with `security-radar-tracker/2` (T-5088, T-5139, T-5140). Unknown
exposure/inspection/corroboration and undefined derived metrics are `null` with named reasons, displayed
as **N/A** across formats and omitted from chart geometry. Measured zero remains numeric.
Advisory reachability likewise remains unavailable without a gate-certified measurement; neither
finding confirmation nor imported packages is substituted for that missing input.
The gate supplies no per-domain exposure/inspection telemetry; package density and lane-B
coverage-cell counts cannot substitute for it, and report assembly gains no new upstream read.
Accepted package counts likewise cannot establish scanner-lead corroboration. Missing corroboration
is a metric-local `corroborated_leads_unknown` reason, not a change to independently measured
coverage or an inferred zero. The known package bucket counts remain separate.
Unconfirmed backlog and withheld packages remain gaps even when an explicit population is
fully inspected. Active chains use certified `component_claim_ids` and count each publishable
member once without changing standalone severity. See
[domain coverage and legacy reads](final-report.md#domain-coverage-and-unknown-measurements-t-5088).

All formats retain the report's certified `attack_chain_cards`, including composed severity and
gap counts. They never substitute member severity. Historical absence of cards uses an unrated
fallback; an explicit empty card list stays empty. HTML and PDF-source rendering fail on
changed, missing, malformed or identity-mismatched claimed dossiers. A pure render without loaded
dossiers retains the certified reference count and names the not-loaded narrative gap.
This does not expose protected source excerpts, patch text or generated payloads.

Executive verification wording follows the recorded `independence.independent` flag, separately
from the unchanged accepted finding state. An explicit false flag never becomes “yes” merely
because state is `confirmed`; absent independence is unknown. Same-provider/model verification
can still be independent under R6. Model distinctness remains a separate ship-block condition.
The contradictory confirmed/false fixture is supported by the finding/gate schemas and serializers;
ordinary R5 adjudication requires independence to confirm and otherwise retains supported evidence
in the backlog. This renderer qualification does not establish a reachable contradictory accepted
ledger, change that policy or introduce another verifier (FR-U01 / T-5238).

The [shared executive document](../../src/appsec_review/reporting/executive_report.py) separates
claim outcomes from publication counts. In the backlog, compare `missing_predicates` with the
review link and independence flag. Only a null link and explicit false flag together say no
independent decision was recorded. The renderer never guesses why a review is missing or uses
unresolved predicates as reasons for withholding. Stages not run are marked **not assessed**,
separate from explicit negative claim decisions. See [how to read these limits](final-report.md#the-executive-pdf).
These labels add no inputs or tunables; Markdown display limits and PDF byte limits are unchanged.
The operator's [paired decision comparison](smoke-scorecard.md#paired-decision-comparison)
runs **after** publication. Neither independent labels nor first-break judgments are accepted
gate inputs. They never alter a package bucket or appear in the customer report.

Private rendering receipt `/2` adds exact Markdown/HTML references without expanding the public
four-key dossier map. Both the receipt and every additional reference must belong to the
accepted gate binding set. Legacy `/1` is read without certifying absent formats or guessing
sidecar paths. JSON keeps the receipt link; Markdown/HTML/LaTeX list only verified references.
See [private format custody](dossier-publication.md#private-format-custody).

### `acceptance`

1. In `acceptance.publish_handoff`, reverify the gate snapshot and report schema.
2. Re-render Markdown from JSON plus its certified format references and HTML/LaTeX from JSON plus
   the same bound dossier projection; require byte equality and require report provenance to name
   the loaded gate artifact.
3. Write hash-bound references under `out/final_report_publications/` with unchanged statuses,
   counts and limitations, stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`) whose item count is publishable
   plus backlog (excluding withheld), seal `jobs/job_final_report_publication/default/attempt_<NNNN>/`
   read-only (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  job["job_final_report_publication"] --> load["load.accepted_gate"]
  gate["jobs/job_final_publication_gate/*/current/out/publication_gate_decisions/"] --> load
  load --> assemble["report.assemble"]
  assemble --> json["final-report.json"]
  assemble --> sarif["findings.sarif + sarif-export-result.json"]
  json --> render["report.render"]
  render --> md["final-report.md"]
  load --> dossier["Hash- and identity-checked dossier JSON"]
  load --> formats["Certified private receipt + format refs"]
  dossier --> render
  formats --> render
  presentation["Executive document: claim scope, decision basis,<br/>verification limits and coverage"]
  presentation -. "HTML projection" .-> render
  render --> html["final-report.html"]
  dossier --> pdf["report.render_pdf"]
  formats --> pdf
  json --> pdf
  presentation -. "LaTeX projection" .-> pdf
  pdf --> tex["final-report.tex / PDF outcome receipt"]
  json --> accept["acceptance.publish_handoff -> out/final_report_publications/"]
  md --> accept
  html --> accept
  tex --> accept
  sarif --> accept
  accept --> out["chmod a-w + atomic current -> attempt_<NNNN>"]
  gate -. "gap / not_run / notice retained" .-> accept
  accept -. "binding or rerender mismatch" .-> reject["reject publication"]
```

The [input contract](../architecture/job-input-contracts.md) confines this job to certified
artifacts. Rendering does not grant payload retrieval access or bypass
[signing enforcement](signing.md).

## Lean decisions

If the [Lean determination jobs](job_lean_determination.md) saved a run, this job writes one more page,
`lean-decisions.md` and `lean-decisions.html`. It lists every finding that was given to Lean, from every
source, with its decision. `final-report.{md,html,tex,pdf}` links to it and marks each of the review's own
findings with its decision. With those jobs off, which is the default, every file stays byte for byte as
it was.

**On the page:**

- Whether the run is incomplete, and why. An incomplete run says nothing about the findings it missed.
- Counts by outcome, source, component and reason, and what the run cost. Refutations that rest on a
  judged assumption are counted apart from the others.
- How long each Lean job took from start to end, with all its attempts, and the sum. The times come from the
  run's log, `data/logs/pipeline.jsonl`. "Work time" is much shorter, because it counts only questions,
  proofs and container runs. A time that the log does not show is unknown: a job that was copied from an
  earlier run has no start there, and an interrupted attempt has no end, so its time is a lower bound.
- For each build profile, how many files the build has and how many did not compile. No finding of a build
  can be refuted while a file is missing, so the final and the detailed report say this too. Runs saved
  before the files were counted have no numbers.
- Findings undecided for the same reason, in one group with the text of the reason once.
- For each refuted finding, the statement and what it rests on, in separate groups: proved, judged by an
  agent, described functions of the target, and libraries that are assumed to work as documented. An
  assumption that a search of the programs confirmed names the libraries that do what the project's own code
  must not do.
- For each refuted finding that relies on a proof about an object, that this takes for granted that no memory
  error happened earlier in the same run of the program. Nobody checks that. If Lean confirmed a memory
  error in the same program, the page names it there. The decision stays as it is.
- Links to the records behind each decision. They stay inside the run folder.
- Findings that were refuted only because the reported input never arrives, as an agent judged. The code
  may well fail on that input. The page counts them and marks each one, because the decision is wrong if
  the agent was.
- For each library, whether the run found known vulnerabilities. See below.

**Contradictions** are the first line of the "Lean decisions" box in the final and the detailed report. It
has the count and names the findings: confirmed by the review and refuted by Lean, or rejected by the
review and confirmed by Lean. Rejected means `contradicted`, `not_reachable` or
`not_exploitable_in_observed_configuration`. These reports don't list rejected findings, so the line gives
the ID that `lean-decisions.md` uses. The line does not say which side is right, and an undecided finding is
never a contradiction.

**Refuted findings** always have their own section on the page. They also stay in the lists of the final
report. To list them in a section of their own there, set:

```toml
[jobs.job_final_report_publication.settings]
move_refuted_findings = true
```

`job_detailed_finding_report` has the same setting. It changes only where a finding is listed. Counts,
ratings and publication status stay the same. A finding that became several claims counts as refuted only
if all of them are.

**No decision in files that another run can read.** `final-report.json`, `findings.sarif` and the exports
made from them keep every finding and never mention a decision. They can be the input of a later run,
whose agents must not see earlier decisions. The executive candidate reports have no decisions either.

**Known vulnerabilities in libraries** are context and change no decision. The answer is one of:

| Answer | Meaning |
| --- | --- |
| Known vulnerabilities, with IDs | `job_dependency_intelligence` matched this version. A match is a lead, not a confirmed vulnerability. |
| None found | It looked this version up completely and nothing matched. |
| Not looked up | It did not look, the version is unknown, or the lookup is incomplete. The page says which. |

A library is matched only by its folder in the target or by its exact package URL. The copy that the
build links from the system is not looked up yet ([T-5291](../TODO.md)).

**When the job fails:** It stops if a finding is missing, has two decisions or differs from what the Lean
jobs were given, or if the findings were read again after the Lean run was saved. In the last case, rerun
the Lean jobs and then this one. Missing or failed dependency records only make the page say that nothing
was looked up.

**When a Lean job fails:** With the Lean jobs on, this job and `job_detailed_finding_report` wait for
[`job_lean_round_record`](job_lean_round_record.md). If a Lean job before it fails, both reports wait until it
is run again. A Lean job that finishes with gaps does not stop them. The page then says that the Lean run is
not complete, and why. Under Dagster a job that fails twice also finishes with gaps. If that is
[`job_lean_claim_intake`](job_lean_claim_intake.md), the reports say that no finding was judged and give its
error message, but they cannot list the findings that were given to Lean.

**When no contract got a model:** The Lean jobs judged nothing and saved no run. This job and
`job_detailed_finding_report` still make their reports and say at the top that no finding was judged, and
why. `lean-decisions.md` and `.html` then list the reason for each contract and every finding that was given
to Lean. No finding is marked. If the run continues an earlier one, the reports also say that the next run
can still start from the earlier saved run. The same happens if no contract is for this target.

## Gaps

The projection retains the gate's limitation IDs and statements unchanged in report JSON.
SARIF accounting carries each `gap` limitation as a `producer-gap/1` record, scoped by that
limitation ID; it supplies no new retryability classification. Publication streams those records to
`gaps.jsonl` rather than emitting an additional string copy of each gate limitation. PDF-unit gaps
likewise retain their canonical records when forwarded to publication, so runtime outcome
aggregation counts each once. The [gate gap table](job_final_publication_gate.md#gaps) names those
causes. `not_run` and `notice` remain separate report limitations. In particular,
`compile_only_nonexecution` is not a claim that runtime checks passed.

Ledger `gap_ids`, gate limitation counts, capability counts, radar-domain gaps and named gap rows
describe different populations and are not additive. For example, `review_degraded` and
`gaps_recorded` may both describe the same ledger population without duplicating ledger identities.
Repeated records for one ledger gap already collapse in the ledger; different subject scopes
remain different gaps, even with identical reason text. The T-5227 repair removes a proved
publication/forwarding duplication, not those distinct scope summaries or CodeQL seed counters.

Radar gap reasons describe unavailable domain measurements separately from the gate's
canonical producer limitations. `surface_exposure_unknown`, `inspected_units_unknown`,
`no_domain_coverage_bound`, `uninspected_exposed_units`, `verification_backlog_unconfirmed`
and `withheld_packages` prevent unavailable or unresolved scope from becoming verified-no-findings.
An aggregate confidence value without all domain percentages is N/A with
`domain_coverage_unknown`. Historical report `/2` and radar `/1` remain readable under their
original schemas and are labelled legacy estimates; no accepted artifact is rewritten.

Gate/reference corruption, schema mismatch and Markdown unequal to a fresh rendering raise
integrity errors and prevent publication. Use streamed `gaps.jsonl` (`appsec-review/producer-gap/1`)
outcomes ([job interchange](../architecture/job-interchange.md)) for walk counts, not repeated
Markdown gap labels. The published summary's `pdf` field carries the renderer receipt's actual
outcome, not the pre-render declaration in `final-report.json`.

## Acceptance

1. **A. Inputs:** Compare consumed `job_final_publication_gate` `current` attempt bindings and
   document hash with report provenance. Verify the bound configuration profile and every certified
   attachment reference.
2. **B. Independent comparison:** Independently count gate bucket memberships and compare with
   report findings, backlog and withheld IDs. Compare state, score, ship-block and limitation
   fields with the gate. Re-render Markdown with the frozen settings and compare exact bytes;
   verify item count excludes withheld.
3. **C. Gaps:** Reconcile streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes with the
   gate's gap limitations and ledger/coverage counts. Record presentation truncation and
   `not_run`/notice limitations separately. Publication with limitations is not a clean review.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace, with
   gate, JSON and Markdown hashes, bucket counts and display settings. Distinguish presentation
   changes from accepted-evidence changes on the next comparison.

## Resume and invalidation

The job has no model, independent result cache, or sub-job unit salvage. `ResumePlanner` reuses
`jobs/job_final_report_publication/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match ([jobs and runtime](../architecture/jobs-and-runtime.md)). Topological `--restart-from-job`
unlinks `current` on `job_final_report_publication` while keeping valid upstream `*/current`
symlinks and historical `attempt_<NNNN>` directories intact; any rerun executes as a whole inside a
fresh `jobs/job_final_report_publication/default/attempt_<NNNN>/` directory, revalidating bindings,
rerendering Markdown/HTML/PDF, sealing `out/` read-only (`chmod a-w`), and atomically flipping
`current -> attempt_<NNNN>`. See [job-local operational tuning](job-tuning.md) and
[final-report](final-report.md#tuning-and-whole-job-recovery-job_final_report_publication).

In a run with Lean results, `input_identity` covers the code that shows Lean decisions, so the job repeats after a
change there ([recovery](recovery-repair.md#lean-jobs-repeat-when-their-code-changes)). Without them it is empty.
