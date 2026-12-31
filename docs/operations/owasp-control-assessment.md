---
title: "Operating the OWASP control-assessment stage"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_owasp_control_assessment"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Operating the OWASP control-assessment stage

`job_owasp_control_assessment` is **enabled by default** in `mode = "assessment"` across all
shipped profiles. Its worker and reviewer profiles are enabled.
It performs bounded accepted-index/source assessment, never target execution or a compliance audit.
See the [workbench architecture](../architecture/owasp-control-workbench.md) for proof boundaries.
The [assignment table](../architecture/owasp-control-workbench.md#control-area-persona-role-and-runtime-skill-assignment)
documents the seven control-area personas and the assessor/reviewer runtime skills. Inspect the
run's pinned guidance bundles to see the exact assignments used.

To interpret an issue using ASVS, use the [job's blue-team reference lookup](job_owasp_control_assessment.md#blue-team-reference-lookup).
The release can associate several CWEs with one control through different failure modes. Its
CAPEC/ATT&CK paths are catalog context, not evidence collected by the job.

## Prerequisites and placement

In Dagster's `wave1_review`, the enabled job waits for accepted component/source/evidence/build
information, CodeQL, artifact-security analysis, Tree-sitter and post-build assessment, plus
review prioritization, code-graph indexing and security tagging when registered. The tag cloud,
classification and graph context route work; they do not prove control outcomes. OWASP then
precedes review data indexing, package assembly, hunting, red/blue review and independent
verification. Prioritization and tagging do not depend on OWASP.

The workbench builds its `tag_cloud` from accepted `tag_assignments` in the `tags`
index. It counts distinct subjects; it does not import the tagging job's `tag-cloud.json`
artifact. For identifiable-data categories, a bounded retrieval returns structural
metadata and citations, not field values or upload samples. Neither that projection nor
a cloud count establishes whether a control passed or failed.

With the collation pass (T-5008, [design](../architecture/collation-pass.md)) the workbench no
longer classifies components itself: it reads the component's `target:*` class and facet tags
from the accepted `tags` index, derives the component roles from them (the control side's roles come
from the chapter role map, since the ingested catalogs carry none), and gates applicability on
the class. A component that is not `target:web-api` gets every selected ASVS control as
`not_applicable` with the target-class citation, except that `target:network-service` (a non-HTTP
listener) admits the transport-agnostic ASVS 5.0 chapters V1, V2, V5 to V8, V11, V12 and V16 (ledger verdict
`partially_applicable`, rows carry `admitted_chapters`) and reports the chapters that could apply but have no
question for it (V9, V13 to V15) as `unsupported_missing_evidence`; one that is not `target:mobile` is
`not_applicable` for MASVS; such a component produces no batch, no `OWASP_WORKER_STARTED` event and
no `control_evidence` fact, and the job ends `SUCCEEDED` with a not-applicable ledger when the
pinned catalogs report no gap of their own. This is implemented: `classify_components` reads the
tags (`tag_assignment` rows of the `tags` index under `max_tag_records`; priority/graph rows are a
separately capped `graph_context`), `build_applicability` applies the class gate first
(`applicability-rules/4`, rows carry `target_classes`, `target_class_citations`, `basis_class` and
`admitted_chapters`), `target-class-ledger.json` records the per-family verdict per component, a
component whose accepted sources no recogniser reads (Python and C/C++ are read; T-5013) is
`unsupported_missing_evidence` ("no supported source language for this component") on every
admitted row, an admitted control with no procedure for the component's languages is
`unsupported_missing_evidence` naming the missing recogniser ("no C/C++ recogniser for this
control"), and a component without a `target:*` tag is `cannot_determine` for every control and
is not dispatched, unless its records show that it receives data over a network: then it is asked what a network
service is asked; when the tag cap dropped a target or facet record the reason is "target class
not read: routing cap omitted tag records" and the component carries a gap. Review data indexing
projects only attempted or reused, subject-bound assessments into `control_evidence`.
`not_applicable`, `cannot_determine`, `unsupported_missing_evidence`, unassessed and subjectless rows
stay in the workbench coverage ledger; omitted unresolved rows retain a counted coverage gap.
Applicable rows without a supported subject have explicit `non_dispatch_dispositions`, no
`OWASP_WORKER_STARTED` event, no model call and no failed batch. Such batches do not consume
`max_batches`; missing coverage remains unresolved.
The handoff's `gaps` are missing coverage (catalog and result gaps); the method limitations stay
under `limitations`; `coverage_disposition` is `partial` while any row is unresolved and
`complete` otherwise. `selection.json` records a `reasons` list per family.
Unit control outputs use `ProducerStatus` and strict `appsec-review/producer-gap/1` records,
including the publication receipt's complete gap list. Each record names its component and controls in
`scope_id` and is written once; a pending review is a gap only if the review never answered. Domain rows and the workbench result
artifact retain their descriptive gap text; those payloads are not additional control records.

Direct CLI `start`, `resume` and `plan-resume` also select security tagging and OWASP after
prioritization/code-graph indexing and before review data indexing. Normal enabled-job filtering
applies: OWASP is selected by default, and `resume`/`plan-resume --force-from` can name tagging
or OWASP only when that job is enabled. Both drivers now use the same typed review-job contracts,
including enabled CI/post-build producers; third-party sync remains standalone. A standalone dispatch must use the run's accepted
upstream handoffs and snapshot, not an arbitrary source tree.
The job opens its explicit producer/index source view before payload validation. The manifest
path and hash must be pinned explicitly; selected reads never fall back to an ambient accepted pointer.
The original manifest and ancestry identities remain authenticated; excluded and superseded ancestor payloads are not
opened or recorded as reads. Selected shards still need the exact admitted dataset owner, schema,
authority and handoff pin. Generated-source and binary-source backing records are separate admitted
custody dependencies; absent grants or unresolved relation endpoints fail closed. The input record
keeps the original manifest hash, a separate view identity and named `not_selected` exclusions.
Default retrieval callers without a selection retain full-manifest verification.
Private publication receipts are checked again on later selected reads, including named bindings,
producer-receipt chains and declared dependencies. A missing, replaced or mutated receipt is an
integrity failure. A dependency outside the selected/admitted inputs is refused before its bytes
are read; it is not silently added to the query surface or to the job's input grants. Required
publication metadata is identified from authenticated producer contracts, never target labels.

For assessment, retain `enabled = true`, `mode = "assessment"` and enabled worker/reviewer profiles,
and configure the intended provider, models and budgets before freezing a new run. Set
`jobs.job_owasp_control_assessment.settings.enabled = false` in central configuration to opt out;
model profiles do not override this gate. Assessment rejects qualification catalogs and a run-owned qualification input.
An unsupported provider or invalid bounds fail configuration validation.

Qualification requires explicit `mode = "qualification"`, both selected model profiles disabled,
and `runs/<run-id>/data/inputs/owasp-workbench.json`. File presence never changes modes. It is a
synthetic integration exercise, visibly qualification-only, with no production-eligible leads.

### Assessment flow

The default `review_flow = "staged"` gives **each role its own** four model turns per
dispatched part. The assessor's work products and conclusion never seed the independent
reviewer's context; the source it looked up does, as plain evidence.

| Stage | Public work product |
|---|---|
| Consider | One question per row, bound to its supported obligation IDs. |
| Elaborate | One observable evidence criterion per row and an optional batch of reads. |
| Gather evidence | The application brings forward supplied evidence and executes only the planned, admitted reads through `EvidenceResolver`. The record lists available evidence IDs by row and read results or gaps. No model call. |
| Assess | A proposed outcome and short evidence basis or named gap for every supported obligation. A decisive outcome requires evidence IDs gathered for that row. |
| Conclude | The existing `owasp-assessment-turn/1` final proposal, citing complete references from that obligation's assessment. It may narrow to `cannot_verify`, not promote an unsupported decision. |

Each question, criterion and assessment basis must be nonempty and fit `max_text_chars`.
The contract advertises that same limit as `max_field_chars`. A length error reports
the actual length and configured limit; a blank or non-string statement is a separate error.
Return the exact keys shown in `response`, not a `response` wrapper. Include `requests`
even when it is empty.

At conclusion, `satisfied` requires a nonempty `supporting` array and `not_satisfied`
requires a nonempty `contradictory` array. Both arrays must be present; both may be
empty for `cannot_verify`. The application never swaps them. Retry feedback names
the missing relation and affected obligation. Only references assessed for that
row and obligation can be used. The application restores publication metadata from
the delivered record before recording the final proposal, without another read.
The run, snapshot, component, build, source, locator (including custody) and content
must still match. The resolver and subject checks still apply before acceptance.
A request for source at conclusion gets one more turn that asks for the verdicts. If that fails too, the
assessor's part ends as `round_limit` and the batch as `incomplete`.

Only elaboration can request expansion; `[]` uses supplied evidence alone. When an assessment
calls source missing that the request may read, the application gathers it and asks for the assessment
once more, so a part has at most five model turns. If that fails, it concludes from the first one. A nonempty
batch obeys the configured request, remaining-query and source bounds. Invalid work
products retry the same stage within the configured retry policy; exhaustion leaves a
gap, not a conclusion. Inspect `parts[].stage_receipt` on a completed or reused role
part for the ordered `stage_products` and final proposal; a failed staged dispatch
retains its completed products on the part. Neither a plan nor an intermediate outcome
is a verified control result.

Reads are fitted to the model's input limit. A file that is too long is given as the lines the questions are
about, not as its first lines. If a turn asks for more than fits, the answers are shortened to whole
lines or left out, and the model is told which. In the direct flow it can ask again; the staged flow has one read
batch, and one more for source that an assessment calls missing. Source that was asked for and left out for lack of room is a limitation on the affected obligations, and
`parts[].unread_sources` counts it. Chosen lines of a long file are a separate limitation and are not counted. In `pipeline.jsonl`, such an `OWASP_RETRIEVAL_COMPLETED` event has
`returned` (`chosen_lines`, `shortened` or `not_returned`) and the lines given: `chosen_lines` (a list of ranges)
or, for a shortened read, `returned_lines`. If you see many of these,
use a model with a larger `max_input_tokens`, or lower `max_source_lines`.

For comparison, set `review_flow = "direct"` in the OWASP settings of the base config or
a selected model profile. This uses the prior retrieve/final loop for **both** roles.
The resolved run configuration, role guidance and model receipt identity distinguish
the flows. Both use the same final citation, corroboration and publication checks.

## Settings

All keys live under `[jobs.job_owasp_control_assessment.settings]` in `appsec-review.toml`.
The closed typed settings parser rejects missing required keys, unknown keys and out-of-range
values. `max_discovery_files`, `max_discovery_bytes`, `max_tag_records`,
`min_requests_per_turn`, `max_requests_per_turn`, `max_text_chars`, `max_list_items`,
`max_citations`, `max_hypotheses`, `max_obligations_per_batch`,
`high_reasoning_tokens_per_subject`, `standard_tokens_per_subject`, `max_assessor_rounds`,
`cannot_verify_review_share`, `first_pass_profile`, `failure_verifier_profile`, `control_groups`, `only_batches`, `only_controls`, `skip_controls`, `macro_facts`, `macro_facts_sha256`, `compiled_branches`, `compiled_branches_sha256`, `handler_questions`, `network_first`, `max_questions`, `wider_repeats`, `whole_source_lookups` and `source_dispositions` are optional and receive their typed defaults (`min_requests_per_turn`
and `max_requests_per_turn` inherit from `[turn_limits]` when omitted from the job section).

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `enabled` | true | boolean | Generic job dispatch gate; false explicitly opts out |
| `mode` | `assessment` | `assessment`, `qualification` | Accepted target assessment or explicit synthetic exercise |
| `review_flow` | `staged` | `staged`, `direct` | Protocol for both assessment roles; no effect on qualification dispatch |
| `reviewer_profile` | `reviewer` | configured `models` key | Fresh blinded reviewer model profile |
| `asvs_level` | 2 | 1, 2, 3 | Upstream ASVS level selection |
| `masvs_profile` | `L2` | `L1`, `L2` | Local aliases, both selecting all 24 MASVS 2 controls; not upstream levels |
| `max_batch_size` | 12 | 1–64 | Control-component rows per batch |
| `max_components_per_batch` | 5 | 1–16 | Distinct components per batch |
| `max_components` | 10000 | 1–100000 | Components accepted for tag-based classification |
| `max_discovery_files` | 100000 | 1–1000000 | Candidate accepted source files per component; omission counts remain explicit |
| `max_discovery_bytes` | 8388608 | 1–67108864 | Accepted source bytes inspected per component, not counting the files that a recorded build compiled: those are always read |
| `max_evidence_per_component` | 60 (`400` in `copilot-prod-hybrid`) | 1–1000 | Accepted evidence, tag-record and priority/graph context bounds per component; a dropped component-level target/facet record is a gap |
| `max_tag_records` | 500000 | 1–5000000 | `tag_assignment` rows read from the `tags` index for classification; reaching it is a gap |
| `max_source_lines` | 120 (`800` in `copilot-prod-hybrid`) | 1–2000 | Source materialization cap, recorded in publication `assessment_bounds` |
| `max_subjects_per_control` | 8 (`32` in `copilot-prod-hybrid`) | 1–64 | Named proof subjects per control |
| (derived) package evidence budget | `model.max_input_tokens` × 4 ÷ 2 ÷ rows in the batch | bytes | Linked caller/callee excerpts carried per package beside the records its questions cite, which are always carried; the rest through expansion |
| `max_batches` | 10000 | 1–100000 | Admitted validation batches (dispatched via dynamic `deque` work-stealing across `validation.cell_01..cell_04` with parallel request-part execution, one more try of a timed-out or failed worker part with the reviewer profile's model when that is a different one, opposing-polarity dissent gating, and as many calls at once as the [shared capacity](job-tuning.md#pools-for-model-calls) allows). When fewer than the batches with questions, the [most valuable questions](job_owasp_control_assessment.md#validation) come first; among equals the next one is of the control chapter asked about least so far, then of the component asked about least, then the one with the most new controls. Which batches are admitted never changes what a batch asks. The rest stay `cannot_verify` / `not_dispatched` with a gap, also where they repeat a question of a batch left out |
| `only_batches` | empty (all) | batch ids, each once | Ask only the questions of [these batches](job_owasp_control_assessment.md#validation), for a trial. Not together with a `max_batches` other than 10000 |
| `only_controls`, `skip_controls` | empty (all) | control ids of the run, each once; only one of the two | Ask only about [these controls](job_owasp_control_assessment.md#validation), or about all but these. The rest is recorded as not checked |
| `macro_facts`, `macro_facts_sha256` | empty (none) | a file below `data/` and its SHA-256, both or neither | [What a compiler front end recorded](../architecture/owasp-control-workbench.md#what-the-compiler-recorded) for macro uses |
| `compiled_branches`, `compiled_branches_sha256` | empty (none) | a file below `data/` and its SHA-256, both or neither | The same for the lines that the preprocessor left out of each build |
| `handler_questions` | true (false for a run resolved before it existed) | boolean | Also ask about [declared handlers of remote messages](../architecture/owasp-control-workbench.md#handlers-of-remote-messages) and about [functions that only the second reading finds](../architecture/owasp-control-workbench.md#code-that-the-first-reading-cant-read). They get batches of their own; the other questions don't change, so their paid answers are reused. A run that has started can take it at a restart |
| `network_first` | true (false for a run resolved before it existed) | boolean | [Places that the network reaches come first](../architecture/owasp-control-workbench.md#places-that-the-network-reaches-come-first). Changes the order, never a request |
| `max_questions` | 0 (no limit) | 0–10000000 | Ask at most this many questions, the nearest first with `network_first`; the others are listed as not checked. The batches that lose a question are sent as new requests, so answers paid for before are not reused for them |
| `wider_repeats` | true (false for a run resolved before it existed) | boolean | Ask [a question of several components](../architecture/owasp-control-workbench.md#the-same-question-in-several-components) once also when their roles or the amount of linked source differ. Set it to `false` for a restart that has to reuse as many paid answers as possible |
| `whole_source_lookups` | false | boolean | Look for what an answer calls missing [in the whole reviewed source](../architecture/owasp-control-workbench.md#looking-in-the-whole-source), and give each question its own room for looked-up source in the review. The first request of a question stays the same; most later ones change, so their [paid answers](job_owasp_control_assessment.md#resume-and-invalidation) aren't reused |
| `max_turns` | 4 | 4–16 staged assessment; 1–16 otherwise | Model-turn ceiling per role and part, excluding bounded same-turn retries |
| `max_assessor_rounds` | 2 | 1?16 | Rounds the assessor of the direct flow gets for a part (an answer, or a request for more source); a repair or retry is not a round. The effective limit is the smaller of this and `max_turns`. The model is told how many rounds are left, and that the last one accepts only verdicts. A part that asks for source in its last round gets one more turn that asks for the verdicts. If it still gives none, it ends as `round_limit`: its rows stay `cannot_verify`, no other model is tried, the row gap says so and the batch ends as `incomplete` instead of `succeeded`. An answer that calls readable source missing gets one more round after the reading, up to two times, also when it was the last one. No effect on the reviewer or on the staged flow, whose turns are its stages. A run resolved before this setting existed counts as 16 |
| `cannot_verify_review_share` | 0.0 | 0?1 | Share of the obligations without a verdict (the assessor answered `cannot_verify` or gave no answer) that the independent reviewer answers too. `satisfied` and `not_satisfied` are always reviewed. The sample is drawn from the row and obligation identity, so it does not depend on order, batch or host. An obligation left out stays `cannot_verify`; the row gap, the `unreviewed_cannot_verify` batch metric and the published `coverage.unreviewed_cannot_verify_obligations` count them. A run resolved before this setting existed counts as 1 |
| `failure_verifier_profile` | empty (off) | empty or a configured `models` key | A second verifier for failures only: it answers the obligations that the assessor calls `not_satisfied`, whatever the reviewer says, blind like the reviewer. A failure is verified only when it agrees; what neither confirms is open and stays a lead. Its model must differ from the assessor's and the reviewer's and be of another family; the same holds for a model that stands in for it. `copilot-prod-neon` and `copilot-prod-neon-no-build` use `claude-opus-5.6` high; it adds one call for each request part with such an obligation and none for other answers. Setting it later in the same run asks only this check; recorded answers of the other roles are reused |
| `first_pass_profile` | empty (off) | empty or a configured `models` key | A cheaper model that says first which questions have nothing the control applies to; those are recorded as not assessed and are not sent to the assessor. Any doubt or failure asks the assessor. The base configuration has no such profile: add `settings.models.quick` with the keys of `models.reviewer`. An enabled profile is checked by the preflight like every other one. `coverage.questions_set_aside_by_first_pass` counts what was set aside, and `worker.first_pass` of a batch names the questions and reasons. Its miss rate is unmeasured |
| `control_groups` | every group `full` | `low` and `medium` list controls once; efforts `full`, `sample`, `model`, `off`; `sample_share` 0?1; `model_profile` empty or a configured `models` key | How much to spend by the worst result a failure of the control could realistically have. An unlisted control is `high`; a listed name that no catalogue has changes nothing. `sample` asks a fixed share of the questions, the same ones in every run and component, and always the V16.2.5 questions about a function that [passes a secret to a logging call](job_owasp_control_assessment.md#validation); those outside the share are listed in `coverage.questions_asked_beyond_sample` and must be left out when a rate is worked out from the share; `model` asks `model_profile` instead of the assessor, which takes over what that model cannot answer, and verdicts are still reviewed; `off` asks nothing. Questions that are not asked become `not assessed` gaps, are never satisfied, and are counted in `coverage.questions_left_out_by_control_group` and `coverage.questions_left_out_by_control` |
| `max_queries` | 12 (`24` in `copilot-prod-hybrid`) | 1–100 | Model-requested retrieval budget per investigation |
| `min_requests_per_turn` | 1 (`[turn_limits]`) | 1–100 (`<= max_requests_per_turn`) | Minimum retrieval requests required on a `retrieve` turn (clamped to `min(min_requests_per_turn, remaining_queries)` when remaining queries are smaller); disclosed in `contract`, `capability_limits`, and `Capability & Artifact Cards` |
| `max_requests_per_turn` | 24 (`[turn_limits]`) | 1–100 (`>= min_requests_per_turn`) | Maximum retrieval requests accepted on a `retrieve` turn; disclosed in `contract`, `capability_limits`, `remaining_budget`, and `Capability & Artifact Cards` |
| `max_text_chars` | 8000 | 1–65536 | Character limit per staged statement and validated final or retrieval text field, including identifiers; choose a value that fits the required IDs. Disclosed in `capability_limits` |
| `max_list_items` | 40 | 1–200 | Maximum list items per final-turn array (`assumptions`, `limitations`, `evidence_requests`, `gaps`, `dissent`, `steps`, `preconditions`); disclosed in `capability_limits` |
| `max_citations` | 24 | 1–100 | Maximum citations per subject assessment or hypothesis; disclosed in `capability_limits` |
| `max_hypotheses` | 8 | 1–32 | Maximum adverse finding hypotheses per control-component row; disclosed in `capability_limits` |
| `max_obligations_per_batch` | 48 | 1–512 | Total subject obligations permitted per batch before splitting |
| `high_reasoning_tokens_per_subject` | 1250 | 50–20000 | Output-token reserve per subject obligation when computing output-safe batch splits on high/xhigh/max reasoning models |
| `standard_tokens_per_subject` | 250 | 50–20000 | Output-token reserve per subject obligation when computing output-safe batch splits on standard reasoning models |
| `dynamic_authorized` | false | boolean | Authorization policy, not adapter availability; no runtime/manual evidence adapter is implemented |
| `model.*` | enabled, `claude-cli`, `claude-haiku-5-5`, `medium`, 24000 / 6000 tokens, 120 s, 1 retry | complete selected model profile | Worker policy; separate job-level gate controls dispatch |
| `models.reviewer.*` | same as worker | complete selected model profile | Separate fresh request context using original evidence, no prior worker answer/transcript |
| `parser_versions.*` | component rules `"2"`; applicability rules `"4"`; batching rules `"2"`; evidence binding `"5"`; subject selection `"2"`; result validator `"5"` | strings | Must equal the versions the code implements (`owasp_workbench/versions.py`); the job's input validator refuses any other value |
| `standards.<family>` | complete catalog pins in TOML | pinned catalog path/hash and upstream identity | Reviewed ASVS, MASVS, MASTG and risk-context catalogs |

Selected model profiles require `enabled`, `provider`, `model`, `reasoning`, `max_input_tokens`,
`max_output_tokens`, `timeout_seconds` and `retries`. Fully assembled requests undergo a second
size check: oversized batches split, and oversized single rows trim bounded context in recorded
order while retaining subject/reference identities. Inspect each part's receipt, estimates,
trim/non-dispatch gaps and independent turn/query budget, not just the original batch count.
See [request assembly](../architecture/owasp-control-workbench.md) for the exact trimming order.
During `batching.assemble`, the `limitations` and `routing_context` of a component are kept with its own
`component_id`, so one component's discovery/tag omissions never leak into unrelated component rows in
the same batch. If cumulative conversation growth exceeds `max_input_tokens` on turn `>= 1` after an
initial call succeeded, the worker records an `OWASP_MODEL_ATTEMPT` receipt (`input_budget`),
appends the failed attempt, and records structured `row_gaps` rather than silently ending the loop.
A request the provider refuses as too long splits the part, like a token-cap error. An answer that goes
over the output cap but still passes validation is kept, and its attempt is marked `output_cap_salvaged`
(event `OWASP_OUTPUT_CAP_SALVAGED`). When a model refused the request before a fallback model answered, the
metrics count the refused calls too.
Enabling assessment requires both selected
profiles enabled; enabling qualification requires both disabled. Token estimates bound requests;
provider output, time, turn and retrieval limits are enforced. No prompt may widen these bounds.

## Catalog checks and supported assessment

The complete pinned catalogs contain 345 ASVS controls, 24 MASVS controls, 292 MASTG supporting
test documents (including `tests-beta`), and 10 records in each Top 10 risk catalog. Independent
Git tree/blob/ID inventories and reviewed normalized-content/license pins validate completeness.
Retain attribution, license text and change notices on redistribution. Replacing a catalog hash
alone cannot authorize changed source text, metadata or an incomplete inventory. Acquisition is an
explicit separate operation in `owasp_workbench.acquisition`; ordinary jobs/tests do not refresh
upstream data. No new live upstream revalidation is claimed by offline acceptance.

Inventory completeness is not procedure coverage. The reviewed static procedures are the four
**Python** ones (ASVS `V1.2.4`, `V6.2.1`, `V8.2.1`, `V8.3.1`) and the **C/C++** ones for the chapters a network
service admits ([list by family](../architecture/owasp-control-workbench.md)), each bound to one recogniser family whose subject is a
complete function with its entry and sink lines. Recognition is narrow and lexical; excerpts must be
materially complete, parseable or scannable, and unredacted. A control without a procedure for the
component's languages, an unsupported language and a scanner gap (macro bodies, K&R definitions,
unbalanced braces) remain unassessed/unresolved and say so. `MASVS-NETWORK-1` has no runtime adapter
even if authorization is enabled. Inspect the architecture's procedure tables before interpreting
results.

## Outputs and interpretation

`coverage.repeated_questions` counts the questions that were not sent because another component holds the same
function with the same evidence; its answer is recorded with both. `repeated_questions_without_an_answer` counts
those whose answer never came: they are unresolved, not clean.

Inspect these run-owned paths after a run:

- `data/configuration/resolved.json` and configuration manifest: frozen global settings identity;
- `data/guidance/<sha256>/`: exact hash-pinned worker/reviewer bundles;
- `jobs/job_owasp_control_assessment/default/current/out/owasp_workbench/owasp_workbench.sqlite`: the
  assessment database of the accepted attempt;
- `out/owasp_model_receipts/*.json` of the same attempt: attempt-scoped model receipts (never shared
  across attempts);
- `out/owasp_documents/`: `standards-manifest.json`, `selection.json`,
  `component-classifications.json`, `target-class-ledger.json`, `applicability.json`,
  `validation-work.json`, `finding-packages.json`, `verified-results.json`,
  `control-results.json`, `owasp-workbench-result.json` and `owasp-workbench-manifest.json` (mode,
  upstream identity and resolved `assessment_bounds`);
- `out/owasp_control_gaps/owasp-control-gaps.json`: the named gaps;
- `data/logs/pipeline.jsonl`: task/worker lifecycle, correlated model attempts, reuse and expansion
  dispositions; and
- `data/telemetry/summary.json`: regenerated by `appsec-review metrics --run-id <id>`, including
  receipt-backed `owasp` coverage, `model_invocations`, and downstream `review_flow` milestones.

`OWASP_WORKER_COMPLETED` is a summary, not an evidence record. It reports row, attempt (when
supplied), observation, gap and distinct evidence totals. Named usage and retrieval counters
take priority over disposition and evidence-ID previews within a 16 KiB compact UTF-8 detail
budget. The central 64 KiB limit applies to the **whole JSONL line** after redaction, including
correlation fields and the newline. `metric_fields_omitted_count` counts unreported top-level
metric fields; `retrieval.omitted_field_count` counts unreported fields within a retained retrieval
map. Preview omission counts refer to whole entries; displayed evidence IDs are limited to 160
characters. For full metrics, attempts and evidence references, read the same attempt's
`<cell_id>/validation/result.json`.

The attempt's own `result.json` does not repeat the rows of the characterization, applicability,
batching, validation, verification and join units. It names each unit's `result.json` with its
SHA-256; read that file for the rows, and keep it with the attempt: a missing or changed one makes
the accepted attempt unreadable.

Reconcile catalog inventory, profile selection, applicability, dispatched rows, independently
reviewed rows, unresolved rows and eligible leads as **different denominators**. Per-row dispatch
and review-attempt counts include only rows actually sent, not unready neighbors in the same
batch. Check `model_calls`/attempts, requested provider/model and available served identities,
reported versus estimated tokens, unknown-usage attempts, retries, source-resolution work and
`model_requested_retrievals` separately. Unknown usage/cost is `None`, not measured zero; verified
reuse records zero **new calls**, not zero historical cost.

Both worker and blinded reviewer requests emit standard model start/terminal events, including
provider failure, timeout and interruption. Their role/persona, batch/cell, job attempt and task
remain correlated through the central stream. Downstream lead/hunt red, blue, verifier and judge
calls use the same measurement helper; completed cells record fresh/reused/not-launched disposition.
Stage timing and failures remain on the existing generic task/step/operation lifecycle. Projection
and package publication retain counts and manifest pins so operators can locate a delivery gap
without interpreting a model proposal as a finding. See [telemetry semantics](../architecture/telemetry.md).

`not_satisfied` is not exploit confirmation. `satisfied` is scoped counterevidence, not a safety
claim. Failed/unsupported/`not_assessed`/`cannot_verify` work is unresolved coverage, not evidence
of a missing control. Dissent, assumptions, evidence requests and limitations must remain visible.
High/Critical or ship-blocking hypotheses are still provisional.

Review data indexing projects results into PRECOMPUTED `control_evidence`; eligible adverse
hypotheses, and failed obligations without one, become provisional `owasp_control` leads and enter
lead/hunt packages; each lead shows whether an independent review confirmed it. Original refs,
scope, independent counterevidence and authority links remain intact. Every PRECOMPUTED
interpretation is indirect for every final predicate; red/blue/verifier roles must retrieve original
evidence and establish their own predicates. They do not inherit an OWASP verdict as direct proof.
Control context is attached only to the same component and resolved primary subject source, not
every package in the component. Worker-facing references use
`query_precomputed query_set=control_evidence`; `query_owasp_workbench` is an application/operator
route, not a new worker tool grant. Its finding-package component/project/control filters resolve
the package's nested identities.

## Failure, reuse and acceptance limits

A completed join must contain every selected control-component row exactly once. Missing,
duplicate or unexpected rows block publication. Cell failure is a scoped gap, not permission to
discard successful siblings. A failure of the machine or of our own code is different: it faults the whole step, which is retried once, and a second
fault fails the job and the run ([recovery runbook](recovery-repair.md#a-step-that-fails-twice)).
Resume the same application run through its normal accepted-handoff lifecycle; do not edit immutable publications or fabricate a successful reviewer record.

Semantic receipts bind mode, local evidence/routing, catalog/proof/rules, guidance, model policy,
bounds and scope. Reuse verifies provenance and rebinds current accepted references. Unrelated
manifest re-pins can reuse unchanged work with no new model calls; relevant source/context,
guidance or model changes invalidate it. Downstream verified expansion is operation-local only
and retains run/snapshot/pin, citation and duplicate-ambiguity checks.
Packages pin assessor and blinded reviewer bundles once in `guidance_by_role`; calls authenticate
and render those pins rather than composing different guidance. Publication fingerprints and
`publication.publish_indexes.invocation_guidance` bind the per-role bundles actually used by
dispatched or reused investigations, excluding merely prepared, undispatched roles.

Scripted offline acceptance covers actual full-catalog publications through projection, packages
and red/blue/verifier request bodies with source retrieval and indirect-proof guards. It is not
live-provider efficacy validation, real-host target execution, runtime-adapter acceptance, exploit
confirmation or customer safety certification.


## Tuning and whole-job recovery: `job_owasp_control_assessment`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `[global] turn_limits.max_requests_per_turn` | `24` | coverage | 1..100; >=min_requests_per_turn |
| `[global] turn_limits.min_requests_per_turn` | `1` | coverage | 1..100; <=max_requests_per_turn |
| `settings.cannot_verify_review_share` | `0.0` | coverage | 0..1 |
| `settings.failure_verifier_profile` | `""` | coverage | empty or a configured `settings.models` key; `settings.models.<name>` may be added with it |
| `settings.first_pass_profile` | `""` | coverage | empty or a configured `settings.models` key; `settings.models.quick` may be added with it |
| `settings.control_groups.low`, `.medium` | control lists of the base configuration | coverage | lists of control ids; without the table both are empty |
| `settings.control_groups.low_effort`, `.medium_effort`, `.high_effort` | `"full"` | coverage | `full`, `sample`, `model` or `off` |
| `settings.control_groups.sample_share` | `0.1` | coverage | 0 to 1 |
| `settings.control_groups.model_profile` | `""` | coverage | empty or a configured `settings.models` key; needed for the effort `model` |
| `settings.high_reasoning_tokens_per_subject` | `1250` | coverage | 50..20000; exact parser/cross-field bounds† |
| `settings.max_assessor_rounds` | `2` | coverage | 1..16 |
| `settings.max_batch_size` | `12` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_batches` | `10000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.only_batches` | `[]` | coverage | list of batch ids; not together with a `max_batches` other than 10000 |
| `settings.only_controls`, `settings.skip_controls` | `[]` | coverage | lists of control ids; only one of the two |
| `settings.macro_facts` | `""` | coverage | empty or a file below `data/`; together with `macro_facts_sha256` |
| `settings.macro_facts_sha256` | `""` | coverage | empty or 64 hexadecimal digits |
| `settings.compiled_branches` | `""` | coverage | empty or a file below `data/`; together with `compiled_branches_sha256` |
| `settings.compiled_branches_sha256` | `""` | coverage | empty or 64 hexadecimal digits |
| `settings.handler_questions`, `settings.network_first` | `true` | coverage | Boolean; an older run counts as `false` until it takes them |
| `settings.max_questions` | `0` | coverage | 0 (no limit) or a positive integer |
| `settings.wider_repeats` | `true` | coverage | Boolean; an older run counts as `false` until it takes it |
| `settings.whole_source_lookups` | `false` | coverage | Boolean; an older run counts as `false` |
| `settings.max_citations` | `24` | coverage | 1..100; exact parser/cross-field bounds† |
| `settings.max_components` | `10000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_components_per_batch` | `5` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_discovery_bytes` | `8388608` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_discovery_files` | `100000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_evidence_per_component` | `60` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_hypotheses` | `8` | coverage | 1..32; exact parser/cross-field bounds† |
| `settings.max_list_items` | `40` | coverage | 1..200; exact parser/cross-field bounds† |
| `settings.max_obligations_per_batch` | `48` | coverage | 1..512; exact parser/cross-field bounds† |
| `settings.max_queries` | `12` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_requests_per_turn` | `24` | coverage | 1..100; >=min_requests_per_turn |
| `settings.max_source_lines` | `120` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_subjects_per_control` | `8` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_tag_records` | `500000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_text_chars` | `8000` | coverage | 1..65536; exact parser/cross-field bounds† |
| `settings.max_turns` | `4` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.min_requests_per_turn` | `1` | coverage | 1..100; <=max_requests_per_turn |
| `settings.model.max_input_tokens` | `24000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.max_output_tokens` | `6000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.model.retries` | `1` | coverage | integer >=0; exact parser/cross-field bounds† |
| `settings.model.timeout_seconds` | `120` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.models.reviewer.max_input_tokens` | `24000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.models.reviewer.max_output_tokens` | `6000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.models.reviewer.retries` | `1` | coverage | integer >=0; exact parser/cross-field bounds† |
| `settings.models.reviewer.timeout_seconds` | `120` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.standard_tokens_per_subject` | `250` | coverage | 50..20000; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.asvs_level` | ASVS level and selected model/framework change the required assessment/control set. |
| `settings.dynamic_authorized` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.model.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.model.provider` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.model.model` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.model.reasoning` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.models.reviewer.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.models.reviewer.provider` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.models.reviewer.model` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `settings.models.reviewer.reasoning` | Model/provider/reasoning or minimum thinking contract changes the reasoning method, not its execution ceiling. |
| `steps.standards_selection.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.characterization.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.applicability.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.batching.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.validation.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.verification.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.join.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publication.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.

### Reading input-budget calibration

`parts[].input_tokens_estimated` is the planning estimate for one part. Each dispatched
attempt records its own `estimated_input_tokens` for the actual turn, including retries and
the current transcript. Compare it with `input_tokens`: a positive `input_estimate_delta`
means the estimator overestimated. `output_tokens` and `cache_tokens` are separate provider
measurements, not deductions. Part and batch calibration totals cover new dispatches once,
not once per row; a missing provider report makes the corresponding total and delta unknown.
A reused receipt or an undispatched part has no new measured usage.
