---
title: "Inference security review operations"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_code_graph_index", "job_final_publication_gate", "job_final_report_publication", "job_inference_security_review", "job_model_connectivity", "job_remediation_planning", "job_remediation_validation"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Inference security review operations

Design authority: [`../architecture/inference-security-review.md`](../architecture/inference-security-review.md).
This page covers operator settings for `job_inference_security_review` (Dagster job
`inference_security_review`). All settings live in `appsec-review.toml` under
`[jobs.job_inference_security_review]`. Each run freezes them into
`runs/<run-id>/data/configuration/`.

**Delivered chain stages (`ec9257bf`, integrated by `b702eb7`):** `attack_chains.compose_candidates`,
`attack_chains.refute_edges`, `attack_chains.verify_weakest_links` run after scoring and before
completeness/ledger/publication sealing. Typed `chain_proposed`, `chain_challenged`, `chain_decided`
events remain in the single `ledger-event/1` stream; a protected `attack-chain-manifest/1` binds
proposals, challenges and terminal artifacts. The ledger names the proposal and chain artifacts by hash and keeps, per
edge, its two claims, the outcome of each dimension and the hash of the whole edge; the evidence itself is in those
artifacts. A ledger that holds the whole edges still loads. Publication now emits `inference-review-handoff/3`.
Checkpoint `18eae9f` aligns the shared `/3` reader and ledger-bound chain membership/publication
verification. `dd1f8018` adds exact chain actor/terminal-cell/original-receipt checks and
`stages.base_review_projection`: enhancement cells/gaps remain in the full ledger but are excluded
from base completeness arithmetic. Ordinary failed/capped chain work cannot downgrade independent
base findings; enhancement limitations still reach publication. Missing/duplicate/corrupt chain
cells or receipts remain integrity failures.
Downstream confirmed-finding dossiers and remediation must reference the exact
accepted findings, adjudications, evidence and scores without changing their state or shipment
decision. The [dossier data inventory](../architecture/dossier-data-inventory.md) distinguishes
the available review/graph/document/build evidence from missing runtime/deployment
gaps.

Default `settings.attack_chains` bounds are 6 links, 8 candidates/composition, 8 evidence rows/obligation and
65536 response bytes. `settings.attack_chains.max_expansions` and `settings.rounds.max_attack_chains` are `"all"`:
every pair of findings that evidence links is composed, about 25 pairs per request (50 at most), highest risk first,
until none is left, and every composed chain is challenged. [Which findings are paired](#which-findings-are-paired)
says what counts as a link.
A request ends where a pair's hash says so, not after a fixed number: when one finding changes, a restarted attempt
still sends most requests unchanged and reuses their recorded answers. When a full reply leaves pairs out, they are
asked again. An integer is a deliberate ceiling; the pairs beyond it are counted as
waiting in the manifest's `work_accounting`, with a gap. Unsuccessful challenges retain gaps.
`scripts/attack-chain-load.py` measures time and memory of this stage and of what reads its chains, for a given number
of findings and without a model.

`completeness.audit` checks every chain in full: schemas, proposal, both challenges, the actors' receipts and the
decision. It then lists each file it read with its hash in `out/claim_ledger/attack-chain-files.jsonl` and records the
hashes of that list, the manifest, the claim projection, the schemas and the checking source files as
`attack_chain_check` in `ledger-head-receipt.json`. Later units and jobs hash all listed files; a changed or missing one
is an integrity failure and is never checked again. They repeat the full check only when the record is missing or the
schemas or the checking source files differ. The final publication gate always repeats it.
Explicit `max_links = 4` remains four; it is never silently widened. Adjudication and chain
composition remain stages of this job, with shared helpers under `review/finding_severity/`
and `review/chain_composition/`, not additional standalone jobs. Missing component severity
keeps composed severity unknown and produces a named gap.

Each inference model table declares `thinking_min_output_tokens` (4096 in the shipped profiles).
For thinking-enabled reasoning levels the loader rejects an output cap below that floor;
requests use the resolved `max_output_tokens` unchanged. Missing selected querying guidance
fails assembly rather than silently dropping the procedure or borrowing packaged guidance.
Querying guidance is appended once to the complete role/task/persona/binary selection, not
rejected because two procedures are already selected (T-5081). The existing request byte bound
derived from the configured input-token cap still applies before transport dispatch; no selected
procedure is dropped and no capability is added.
Alternate-CPG queries likewise require the typed `alternate_cpg_index` input from
`job_code_graph_index`, its admitted handoff pin and verified shard bytes. Inference, package
assembly and OWASP share this explicit optional-evidence requirement (T-5080); missing data is
not clean coverage, and a successful read does not by itself establish citation or correctness.
The worker-turn schema is generated from the capability tool catalog by `scripts/generate-docs.py`;
retrieval requests use `parameters`, and the schema includes scoped locators and `expand` labels.

The five continuity dimensions are identity, privilege, trust boundary, artifact/deployment and
temporal. Refutation must be independent; a required weakest-link verifier must also be
model-distinct. Deterministic `attack-chain-continuity/2` evaluates native values, not model stance.
Each native edge resolution separately bounds and charges every physical `trace`/`find` query;
exhaustion leaves all its obligations unresolved. Artifact/configuration/deployment identities
must resolve and connect; conflicting artifact/temporal configuration identities contradict
continuity. Evidence caps cannot turn a retained prefix into proof of omitted rows.

`continuity_producers=[]` by default: no native deployment-continuity exporter is commissioned.
Source/build facts and seed prose therefore cannot manufacture a confirmed deployed chain.
`derived_continuity = ["same_native_executable"]` adds the one deterministic source that exists
today: when both entities of an edge resolve to source files that the accepted native build
compiles into objects linked into the same executable or shared library (a static library is
followed one hop), identity and privilege continuity are SATISFIED with reason
`same_native_executable`, and the evidence row carries the derivation (build unit, bound compile
and link databases with their hashes, the two compiled objects and the final link command). Trust
boundary, artifact/deployment and temporal stay unresolved from this source (no deployment, zone
or timing facts exist) and it never contradicts: two different binaries do not prove separation.
The derivation runs inside the stage's edge resolution, so the composer and every challenger see
the same rows; a challenger cannot cite or drop them. Such a chain reaches `qualified_supported`
with the three unresolved dimensions as named limitations once its independent refuter succeeds.
Without any continuity source (no producer and derivation disabled or no accepted native build),
the composer cell is not launched and the manifest names the gap. Admitted pairs are ordered
seed hints first, then by the risk of their two findings. With derived continuity alone a pair must also share a
native executable. No admitted pair means no composer cell.
Red/hunter seeds are optional priority hints, not a prerequisite for composition. With at least
two supported/confirmed components, positive configured chain capacity and an available continuity
source, the composer can propose from admitted pairs even when no seed was supplied. Seed prose
is stripped; neither seeds nor a composer's rationale establish continuity.
Supported components cap the chain at `qualified_supported`; missing challenges/no meaningful
counted continuity gives `insufficient_evidence`, contradiction gives `refuted`. A chain cannot
upgrade its component findings or sum their severities. The final report lists only confirmed and
qualified-supported chains, and its `attack_chains.reason` and `status_counts` (also on the gate's
`capabilities.attack_chains.status_counts`) say how many candidates were proposed, admitted,
refuted or insufficient, so "none available" is explained. See
[`review/attack_chains.py`](../../src/appsec_review/review/attack_chains.py) and the
[completion contract](../architecture/evidence-completion-and-remediation.md).

`INFERENCE_REVIEW_ATTACK_CHAIN_COMPOSITION_COMPLETED`,
`INFERENCE_REVIEW_ATTACK_CHAIN_CHALLENGE_COMPLETED` and
`INFERENCE_REVIEW_ATTACK_CHAINS_PUBLISHED` record bounded candidates/frontier/challenges/
independence/outcomes/gaps/durations. Read [completion metrics](metrics.md) as attempted work,
not accepted chain evidence; source/seed/model prose never enters these event payloads.

### Which findings are paired

Two findings are given to the composer as a pair when all of this holds:

- both are supported or confirmed, and the final technical severity of each reaches `vetting.severities` (of a range,
  the upper end counts; a finding without a valid rating is kept);
- the issue gate let both of them through. The job reads that from the gate's records in this attempt
  (`issue_stream.gate_decisions`). A finding without a record stays out, with a named gap. If the attempt has no
  records at all, the job stops;
- at least one of them is confirmed;
- accepted evidence links them, or a chain seed of a review lane names the pair.

[`review/finding_links.py`](../../src/appsec_review/review/finding_links.py) finds the links once per finding and builds
the pairs from them, so the pairs and the memory follow the number of links, not the square of the findings. With a
whole-program call store only the number of call questions still grows with the confirmed findings times all findings;
they cost time, no model calls. A finding stands for its own location and the functions that hold it.

| Kind | Two findings are linked when | Not used, because it would join nearly everything |
| --- | --- | --- |
| `call_path` | they are in one function, or the function of one calls the other's | a common caller; a longer path through a function with more than 10 callers or callees |
| `data_flow` | both functions are on one accepted `dataflow_path` | a shared source or sink kind |
| `same_object` | one uses, on its own line, a field, global or memory object that the function of the other uses too | an object that more than 30 functions use |
| `produces_needs` | a leak (`info_disclosure`, `out_of_bounds_read`) meets `memory_corruption` or `use_after_free` in the same executable; only the leak with the highest risk is paired | every further leak; "file, command or privilege control leads to anything" |

The code graph of a run holds only part of the calls. Calls of any length come from the published
[program stores](../architecture/reachability-core.md) of the run's C++ databases, the same ones that the issue gate
asks. Without a store the lookup knows direct calls only, and every longer path is unknown, never "not linked". If only
some of the C++ databases have a store, a path that the stores show still links two findings, but no path is also
unknown. Each database without a store is a gap that names the database and the findings it affects.

A lookup that fails or has no data for a finding (its file isn't in the graph, no executable is known, a field is too
common) is a gap `attack_chain_link_unknown:<kind>` with the reason and the findings. It never makes a pair, and the other
kinds are still tried. The composition record's `links` holds the counts: findings left out below the
severity, pairs by kind, and call paths asked, linked, not linked and unknown. Each pair in a composer request says
which links it has, so the composer knows why it was asked.

What this leaves out: a chain whose steps meet only in a dispatcher or main loop, only in a very common field, or only
through files, commands or accounts without a call or data flow between them, unless a review lane proposed it.

## Following a published result

The direct CLI and Dagster's `wave1_review` select enabled jobs from the same registry and
contract-derived graph. Registration establishes where a producer *can* run, not that it ran
or that its output reached a particular worker. Start with the frozen profile, then follow the
accepted handoff, the specific reference or shard, and (for evidence use) its citation.

| Operator question | Source of the answer |
| --- | --- |
| Which behaviors and identifiable-data categories were observed? | [Accepted tags and precomputed behavior summaries](job_review_data_indexing.md). Structural metadata and counts are routing context, not samples or control decisions. |
| What control was expected on this flow, and what remains unknown? | [DFD assessments](threat-model-generation.md#roles-assumptions-stride-and-subsystem-pieces) name evidence or a missing fact and its supplier. The [ASVS crosswalk](job_owasp_control_assessment.md#blue-team-reference-lookup) describes the pinned catalog, not a target result. |
| What did a particular cell receive or cite? | The [protected activity timeline](finding-metrics.md#following-one-hunter) follows an accepted cell. A grant is not a lookup, and a returned row is not necessarily dispatched or cited. |
| How were the lanes graded? | The [keyed scorecard](smoke-scorecard.md#separated-team-grading-multi-origin-attribution-and-marginal-comparison) uses published accounting; the answer key is not a review input. The scanner-blind setting defaults to false and a unit assignment alone does not establish independence. |

## Model selection and upgrade

The checked-in models are the `dev` profile. Real reviews select a production profile with larger
limits. `prod` binds the verifier to its own `verifier` profile (`claude-opus-5-5`), while its default
and strong profiles both name `claude-fable-5-2`. A distinct profile name does not guarantee a
distinct provider/model identity: `copilot-carbon-prod` uses Gemini 4 Carbon for every review role.
`copilot-prod` uses distinct Sonnet and Opus identities for those roles, but inherits a Claude CLI
hunt planner; the Copilot account/catalog probe does not prove that inherited provider is ready. See
[`model-profiles.md`](model-profiles.md) (`APPSEC_REVIEW_PROFILE=prod`, or `--profile prod` on the scripts).

Models are configured as named profiles. Each role uses one profile, and a role without an entry
uses `default`:

```toml
[jobs.job_inference_security_review.settings.models.default]
provider = "claude-cli"          # claude-cli | anthropic-api | copilot-sdk
model = "claude-haiku-5-5"       # development default; upgrade for real reviews
reasoning = "high"
max_input_tokens = 128000        # per turn; the request byte bound is 4x this (T-5023)
max_output_tokens = 32000        # per turn; thinking tokens count (a final turn over it is kept, see below)
max_queries = 40                 # retrieval requests per cell
max_turns = 4                    # model turns per cell in the shipped development profile
timeout_seconds = "detailed_model"   # one model call: a shared timeout, 1800 s
thinking_min_output_tokens = 4096

[jobs.job_inference_security_review.settings.roles.independent_verifier]
model_profile = "verifier"       # the base declares this separately on Sonnet
```

The checked-in default is the current Haiku model, which keeps development and fixture runs cheap.
`max_queries = 0` is a final-only cell: ordinary review and attack-chain cells preserve zero,
execute no worker retrieval requests, and retain a budget gap if the worker asks to retrieve
instead of returning a final answer. Positive query caps and all other resource bounds remain
unchanged; zero never falls back to one query.
To upgrade for a real review:

1. Change `model`, and `reasoning` if needed, in the `default` profile. To use a different model
   for some roles, add a profile such as `[...settings.models.review]` and point those roles at it
   with `model_profile = "review"`. A `default` profile is required, and a role that names a
   missing profile is rejected.
2. Revisit `max_input_tokens`, `max_output_tokens` and the job budgets
   (`[...settings.budgets]`), because larger models cost more per turn.
3. Start the run. `job_model_connectivity` confirms that the provider serves every
   configured model, including this job's profiles, before any review work. An unavailable model
   blocks the run.

**What a model change invalidates.** Provider, model and reasoning are inputs to every cell
fingerprint, so a run after a model change executes every review cell fresh and does not reuse
cells from earlier runs. Package assembly and the other upstream jobs are not affected. The run's
resolved-configuration hash also changes. By contrast, `[turn_limits].response_remediation_attempts`
(default `3`, range `0..16`; see [LLM response contracts and remediation](../architecture/llm-response-remediation.md))
is an `execution` operational setting excluded from `cell_fingerprint`: tuning it adjusts how many
in-place structured-response remediation turns a cell, triage batch, hunt planner, or bounded
comparator may take without invalidating accepted cell receipts.

**Independence.** The blind verifier must be a different actor from the red and blue cells. It does
not need to be a different provider. For ship-blocking findings it should run on a different model
profile (decision 2); see [Configuring a distinct verifier](#configuring-a-distinct-verifier).
Every finding package records `independence.provider_distinct` and
`independence.verifier_model_distinct`, so a run that uses one model for every role is labelled as
such.

Confirmation also requires actual blindness and evidence lineage (T-5144): the verifier must
support each required predicate with complete, admissible evidence tied to its own retrieval
receipt. Fresh requests are checked for red/blue narrative markers and other actors' identities.
A reused cell must have a well-formed `verifier-request-check/1` for the same cell, attempt and
complete marker set, with nonempty request hashes and an explicit passing check. Missing,
malformed, stale or failed checks produce `independence_gap: verifier_request_check_unavailable`;
they never count as a clean request, even when every narrative is too short to supply a marker.
Existing admissible support remains supported rather than confirmed, and citation/source gaps
remain explicit. Older checks that did not bind actor markers cannot establish replayed
independence. The final publication gate preserves the accepted adjudication; it does not repair
missing upstream blindness evidence or rerun R5/R6.

**Repeat after a memory fault.** When a worker process dies from a memory fault, its step runs once
more in the same attempt and reuses the cells that already succeeded. The check file is written when
the claim is settled, so a verifier, judge or club verifier that answered just before the fault can
have a receipt and no check file. That cell is not reused: the question is asked again under the next
attempt number, and the cell folder then holds two succeeded receipts. The claim's cell record names
the attempt that counts. With model recording set to `reuse`, the recording answers the repeated
question. A check file that exists but is damaged or covers other markers causes no new question; the
result stays not independent. That is also the outcome when a red or blue cell failed before the
fault and succeeds in the repeat, because the marker set then differs.

### Configuring a distinct verifier

`[...settings.verification].require_distinct_model_for_ship_blocking` (default `true`) requires the
verifier's model profile, meaning its provider and model, to differ from every red cell's on a
claim before that claim can be published as `ship_blocking`. A confirmed finding that would block
but was verified on the red cells' model is published as
`ship_blocking_pending_distinct_verification` instead. Confirmation itself does not change: a
same-model verifier can still confirm a claim.

The checked-in `dev` configuration binds `independent_verifier` to `verifier` (`claude-sonnet-5-5`)
against `default` (`claude-haiku-5-5`), `prod` and `fast-triage` bind `independent_verifier` to
`claude-opus-5-5` against `claude-fable-5-2` discovery and `claude-sonnet-5-5` `blue_team_refuter`,
`copilot-fast-triage` binds `independent_verifier` to `gpt-6.3-astra` against `gemini-4-carbon`,
`copilot-prod-neon` and `copilot-prod-neon-no-build` use [two verifiers](#two-independent-verifiers),
and `copilot-prod-hybrid` binds `independent_verifier` to 3rd-family `claude-sonnet-5.5` against `gemini-4-neon` and `gpt-6.3-astra` discovery, so all of those profiles
satisfy distinct-model `ship_blocking`. In uniform profiles (`copilot-carbon-prod`,
`copilot-prod-astra-6.2`, `copilot-prod-opus-5.5`, `copilot-dev-*`) where Red and `independent_verifier`
share one model, every otherwise ship-blocking finding is published as
`ship_blocking_pending_distinct_verification`, the handoff's `verification` record carries a
`warning`, and the job writes an `INFERENCE_REVIEW_VERIFIER_NOT_DISTINCT` event. Profiles can also
set `rounds.selective_followup_enabled = true` (1-hop cross-file Round-2 fulfillment on packages
with open obligations), `rounds.max_reanalysis_bounces` (`2` in `copilot-prod-neon`, `copilot-prod-neon-no-build`
and `copilot-prod-hybrid`, `1` in `copilot-prod-neon-hydrogen` and `copilot-prod-opus-5.6`, streaming
candidate claims via `CooperatingStagePipeline` and lock-free `AtomicMaildirSpool` handoffs with
cross-lane team slot reclamation and pre-fanout claim deduplication while
`club_verification.verify_propositions` overlaps `lead_review.teams` + `hunt_review.teams`), and
dual-gated conflict tie-breaking on `roles.adjudication_judge`
(`when = "conflict"` and `r3_tiebreak_enabled = true` under `r3-verifier-judge-tiebreak/1`).

### Fewer verified claims of the club

Every claim of the club that passes `[vetting]` is verified by every independent verifier. That can be the most expensive
part of a review. `[...settings.club_verification]` limits it, for example in `data/local-exclusions.toml` of the host:

```toml
[jobs.job_inference_security_review.settings.club_verification]
known_route_only = true      # a route from untrusted input is known
min_ceiling = "critical"     # it may be critical
max_claims = 100             # the first 100 of these
```

[A limit on what is verified](../architecture/filtered-issue-stream.md#a-limit-on-what-is-verified) has the order and what
happens to the others. They are reported as not verified.

The table may change between two starts of one run. Only the review job runs again then. With
[`--recording reuse`](recovery-repair.md#reusing-paid-answers-after-a-restart) since before the first of these starts, a
claim that was already verified costs nothing again: the limit decides which claims are asked about, not what is asked.
So a review can start with a small number and get a larger one later. Without recording, all of them are paid for again.

### Two independent verifiers

`[...settings.verification].independent_verifiers` lists the model profiles that check every claim. Not set
(the default) means one verifier, the profile of `roles.independent_verifier`. `copilot-prod-neon` and
`copilot-prod-neon-no-build` list two:

```toml
[jobs.job_inference_security_review.settings.verification]
independent_verifiers = ["verifier", "verifier_second"]  # claude-opus-5.6 and gemini-4-neon, both high
```

The list must contain the profile of `roles.independent_verifier`. Two profiles with the same model, or with models of the
same family, are refused when the configuration loads. Each listed model checks the claims of both lanes, the club's
claims and the weakest link of an attack chain in its own cell, a new conversation with the same evidence and tools. A
verifier is not told about the finder's reasoning or another verifier, and no prompt names a model. Code decides
(`review/verifier_pair.py`, `independent-verifiers/3`), not a model:

| Answers | Result | Recorded as |
| --- | --- | --- |
| All confirm the same fault, each with its own resolving citations | `confirmed` | a verified issue |
| All confirm the same fault, but no machine check could judge the missing bound at least one cites | `supported` | "machine check missing: ...", labelled `confirmed_without_machine_check` in the verification backlog |
| All reject | `refuted` | refuted |
| They differ, or one cannot tell | `insufficient_evidence` | "verifiers disagree" |
| All confirm, but another place or mechanism | `insufficient_evidence` | "verifiers confirm different faults" |
| None can tell | `insufficient_evidence` | "no verifier could decide" |
| One gave no valid answer | `insufficient_evidence` | "only one of two verifiers answered" |
| None gave a valid answer | `insufficient_evidence` | "no verifier answered", whatever the finder and refuter say |
| All confirm, but every one of them is also a finder of the claim | `insufficient_evidence` | "every confirming verifier also found the claim" |

For a numeric or bounds fault, a cited missing bound counts as shown only when the recorded guard and range facts, or
the function's control flow, show the cited code unguarded. `evidence.bound_check` says why they did not: the code was
not analysed, the data does not settle it, or a fact shows a bound. In the first two cases our data is missing, not the
verifiers' proof: the claim is shown as confirmed by all verifiers with the missing check named, is never called
machine-proven, never ships as blocking by itself and stays out of the issues. This needs several verifiers; a run
with one verifier has no such label.

Judged are the sinks that the claim, the citation or the same answer names by identity and those at a single line that is
cited or that the claim names, so a bound recorded at the cited guard line counts although another copy is named as the
sink. The sinks of a whole function or of a block of lines count only when nothing more exact names one. If any of them has a recorded bound,
that verifier stays undecided. So it does when a recorded fact, whoever cited it, speaks against any other required point, for example a data flow path against
reachability. The review lanes and the club use the same rule. As for a full confirmation, one of the verifiers may run
on the model that found the claim as long as another confirming verifier does not.

The ship decision names these claims as `confirmed_by_all_verifiers_without_machine_check`, and the reports count them
above the rest of the backlog as findings that need a human decision before shipping. `verifier-results.json` holds them in
`confirmed_unchecked`, and the final report, the executive report and the model comparison list them under "Confirmed by all
verifiers, automatic check incomplete", directly after the confirmed findings: title, severity, place, what each verifier
said and what the machine check lacked. They are likely real and a person should look at them first, but they are in no count
of confirmed issues, no tracker and no OpenVEX statement. Only standing claims that every verifier confirmed are in the list, no
duplicates and nothing out of scope. A claim that the review and the club both have is in `verifier-results.json` once: the
review's result counts, and the club's only when the review neither decided the claim nor got an answer from a verifier. The
reports hide secrets in titles and in what the verifiers wrote; the JSON file has their words unchanged. An accepted risk is left out as everywhere, and a claim that a Lean proof set apart
stays in the Lean section. For a run from before the list, the final and executive reports show what its finding
packages have and the model comparison only the count. The missing machine check alone
starts no further round of questions; another open point still does.

The same fault means that the citations for the place (`affected_construct`) and for the mechanism (source to sink, guard,
configuration) meet, at least one of them at the same or neighbouring lines. One verifier's place may be the other's
mechanism. The same function counts as the same place; the mechanism must then be the very lines both cite, so two
different faults in one function are no agreement. If one verifier cites its place only as a whole file, that meets the other's
lines in this file only when these are what the claim is about: the lines or the item its own evidence names there, or any
line if the claim names the file itself and nothing in it. Lines cited for the mechanism must still be the other's.
`same_fault` records how they met (`line_in_named_file` in this case). A judge cannot change the
result. If a verifier's model refuses a request, a model of `refusal_fallback_models` may answer for it only when its
model and its model family differ from the other verifiers' and from the models that may stand in for them; the record
names the model that answered (`answered_by`, `stand_in`).

A verifier can look at a claim again in a further round. Its last answer counts, but no earlier one is lost: `looks`
lists every answer with its reason and citations, `changed` marks a verifier that answered differently, and its `reason`
says how. A verifier that confirmed and can no longer tell has withdrawn its confirmation, so the claim is not confirmed;
the same holds for a rejection. When a further look gives no answer at all, the last confirmation or rejection stands and
the failed look is recorded; an earlier "cannot tell" is then a missing answer. The reason ("its answer at look 1 stands;
look 2 gave none") is shown with the verifier in the finding package, the reports and the trackers. The reason of a
verifier that cannot tell also names what it said was missing, up to three things.

Red, blue and every verifier, also a single one, can read the code they ask for. The tool `read_source` takes a path with a line or line
range, a path alone, or a function's name, and returns the numbered lines of the accepted snapshot with the item to cite.
It needs no syntax data and says when a file is not in the snapshot or how to read on. What looks like a credential is
hidden with the shared redaction, also in comments, strings and macros, and a private key wherever the lines that are read
begin (`review/shown_lines.py`). Of what that hides only names of the program are shown again, and only in code.

Lines outside the cell's scope are withheld and counted (`withheld_out_of_scope`). If our own index row lacks what the
scope check needs, the answer names the place as found but not shown, so it's never read as "there is nothing".

Of a line with more than 1,000 characters an answer shows the first 1,000 and lists the line in `cut_lines`. The locator
field `character` reads it from there on, and a search for a name shows the part around each use. A request for lines or
a file with another tool is answered in the same way.

Its first request already holds, as far as the run has them (`review/verifier_context.py`):

| Part of the request | Contents |
| --- | --- |
| `source_lines` | the functions around the claim's places and those its text names, whole as far as they fit |
| `calls_around_the_claim` | the direct callers and callees of those functions, each `exact` or `possible`. If none is recorded, the request says that this does not mean that there are none |
| `route_from_untrusted_input` | the result of the reachability check if the claim had one before, with its path (`exact`, `possible` or none found). Steps in files that are not shown to reviewers are left out; the note counts them and the route is then only `possible`. A route does not show that the value is under outside control |
| `where_the_value_is_checked` | where the values the claim depends on come in and are checked, see below |
| `source_notes` | what could not be given, and why |

#### Checks that are far from the claimed code

A size that a loader rejects never reaches the function that uses it, so a verifier that sees only that function confirms
a fault that cannot happen. `review/value_checks.py` therefore searches the source for the values in the claimed lines
(members, parameters, results of calls) and lists, with the code as far as the request has room:

- checks that leave the function or limit the value where it comes in, also in the callers of the claimed function;
- other comparisons of the same member. A member counts with its type; where the type is not certain, the entry says so. A comparison
  of another member of the same object doesn't count;
- the code that sets the value or reads it from raw data.

The search starts at the functions the finder names. If the gate judged the claim at other places too (`places` in its record),
their functions follow; only their code is shown, not what the gate said about them. The number of values it follows is limited:
sizes and indexes calculated in an access come first, then those used as they are, then the rest.

The section and its code get at most a quarter of the request's room for source, because every turn of a conversation holds
them again. The places where the value comes in come first, and among them the functions that check the most
values, so that one value with many checks doesn't take the room of the others. All other places together get a twentieth of the room.
28 KB (or two fifths of a smaller room) stay free for source that the verifiers ask for later. What has no room is listed
with file, line and function. `not_known` says what the search can't tell, for example callers or writers that it did not see.
A lookup that ran out of time is named there first and with the outcome. What was not found then proves nothing, no result of
that search is kept for the next claim, and it holds no claim back on its own.

The question asks where the value comes in, what checks it there and whether every
path to the claimed code passes that check. Both answers need the lines: "a check elsewhere prevents this" and "there is no
such check". Two rules hold for the outcome, in the review lanes and in the club, with one verifier or several:

- A check elsewhere counts against a claim only when nothing in `not_known` leaves another path open. Otherwise the
  citation is recorded as `not_counted` and the claim stays open.
- A claim isn't confirmed while the code of a check where the value comes in was neither shown nor read. It stays `supported`
  with the gap "not confirmed: code where the value comes in, with its checks, was neither shown nor read" and the places,
  its guard counts as unresolved, and the trackers show it as undetermined. The next round's request holds these places
  before anything else; if they are still unread after it, they are only named and don't hold the claim back.

A required check that had no room in the request gets one hand-over round for exactly that reason, whatever
`max_reanalysis_bounces` says (`checks_owed` in `review/streaming_pipeline.py`). Only the verifiers are asked in it: no red, blue
or judge call, no further search. A claim has it once, and only while the check can still decide it: not when a verifier rejects
the claim, when two verifiers confirm different faults, or when no index has the check. An undecided verifier counts, because the
missing check may be why. In the lanes the stage event is `checks_handed_over`. The claim stays open, with the place named, when
the round can't take place because the budget is used up or the run stops, and when its verifier call fails; the round before it
stands then. That is deliberate: a used-up budget must not confirm a claim whose required check nobody read.

Checks in the callers of the claimed function count for the second rule only when every known caller checks the value. If one
way in is open already, checks on the other ways can't prevent the fault; they are listed, not required.

Only code that can decide counts for the second rule. When the bytes of an object come in raw, a function that compares its
fields is required if the check ends in a failure (`return false`, an error value, a throw, a logged error) or if the function sets the
field; one that only skips, stops drawing or picks a value is listed. A function that sets the field of a local object that is
neither returned nor stored nor given to the claimed code is listed too.

Code that nobody can read, such as a missing header or a generated file, never keeps a claim from being confirmed and
starts no round. It is named in the request and in the result (`checks_elsewhere.not_read`, with the gap "nobody could read
this code"). That also holds for a function that the shown code calls to check the claimed value and whose code is in no
index, as with checks generated during the build: it is named, and no round is started for it. It leaves the ways to the claimed
code open, so a check elsewhere can't refute such a claim.

Generated code is searched and shown when the syntax job recorded it (`generated_code: true`). When the type that holds the
value is in a generated or other project header that is missing from the index, the request says so by name, and a check
elsewhere can't refute the claim. The search covers C and C++. For claimed code in another language the section says only that
(`not_available`), and nothing follows from it.
The adjudication records both rules as `checks_elsewhere`. Its `policy_sha256` contains the version of these rules and of the
rule for a single verifier.

What an entry says about the effect of a check is limited to what the text shows: that the check is an assertion or exists only
in a debug build (it can then neither be required nor refute a claim), that the line rejects only small or only large values,
or that the field is set again further down. Beyond that the section says that the effect was not judged.

These ways to fill a field are followed: assignments, `T x = {a, b}` and `{.field = a}`, reads and copies of the size of the
object (`sizeof(T)`, `sizeof(*p)`, arrays, `Read<T>()`). These are only named in `not_known`, since the text doesn't show whether
they fill the field: `Load<T>()`, an object used as raw memory (`(int *)&x`), macros that build the field's name with `##`,
lists whose parts can't be matched to the fields, and claimed code that takes the bytes itself.

The search stays bounded in a large source tree. It reads the text index directly and keeps what it found for all claims of
the job. For one claim it reads at most 1,500 different files and looks for a type in at most 200 files, for a member in at most
60; what a limit cuts off is in `not_known`. The limits don't depend on time, so the same claim gives the same request.

#### When the only verifier rejects a claim

With one verifier, its rejection used to vanish when none of its citations was direct evidence: the claim ended as plain
`supported`. A citation that needs reading (`analyst_assessed`), one that only gives context (`indirect`) and a guard fact that is
not shown to bound the operation (`qualifies`) still prove nothing. But the claim now ends as `insufficient_evidence`
with "not confirmed: the verifier disagrees", the verifier's reason and the lines it cited (`verifier_objection` in the
adjudication). It gets no finding package, so it is neither shipped, repaired, given a proof of concept nor stated in OpenVEX. The report
lists it under "Not confirmed by the verifier", the trackers as undetermined. A rejection backed by evidence that counts as
direct decides the claim as before.

#### Code that a verifier asks for

What a verifier names as missing at the end of a round (a file with lines, a function, the uses of a name) is given to all
verifiers of the claim in the next round, together with what they had read before (`review/asked_source.py`). They see
only the source, never who asked or what the other one answered. The shortest named places come first; all handed source
together takes at most a fifth of the model's window (`handed_source_room`), so that there is room left to read more. In the club, such a request starts another round if it
brings source that nobody has seen; if it brings none, there is no further round
(`reanalysis_short_circuited_unchanged_scope`). In the review lanes the source comes with the next challenge of the claim, but
a request alone starts none. The weakest link check of a chain has the tool, not the prepared parts.

`copilot-prod-neon` gives verifiers `max_turns = 12` and `max_queries = 96`: with 4 turns nearly every conversation ended
because of the limit while it was still getting answers. A frozen run adopts both values with a restart.

A claim that a dependency's version rules out afterwards is recorded as `confirmed_then_ruled_out`. Every claim's
adjudication holds `verifier_panel` with the finders' models, each verifier's model, result, reason and citations. The
handoff lists the claims that were not confirmed by all in `verifier-results.json`; the reports show them under "Not
confirmed by all verifiers", with their own count, never among the issues. Results of a run with one verifier have no such
record and are labelled "one verifier checked this claim"; `verifier-results.json` then exists only when that verifier rejected a claim or left
code unread where a value comes in.

Each verifier is one call per claim for limits and budgets; the review pool grows with their number. When the list changes
in a run that has answers, the finders' and refuters' requests stay the same and their recorded answers are used
again; the verifiers and what follows them run again. An answer belongs to its provider, model and reasoning, so an
answer of the earlier verifier never counts for another one. A run that was frozen with one verifier adopts the list, the
new models and OWASP's `failure_verifier` with a [restart](recovery-repair.md#operational-configuration-revisions).
Only `job_inference_security_review` and `job_owasp_control_assessment`, and the jobs after them, become out of date.
Lead triage (`triage.lead_severity`) runs in parallel, combining `binary-hardening-rules/1`
and structural YAML/HCL/Dockerfile/JSON manifest excerpts, then gives every lead in scope a
[first check](lead-severity-triage.md#first-check-of-every-lead), feeding deduplicated consolidated Lead
packages (`max_leads_per_package = 16`) and Hunt packages (`max_operations_per_hunt_package = 10`
across unclamped multi-wave `hunt_plan` areas, `gpt-6.3-astra` `planner` in `copilot-prod-hybrid`)
evaluated under `obligation-rules/2` (`access_control`, `concurrency`, `resource_consumption`,
`disclosure`). When one scanner rule reports the same code pattern at 25 or more places, only 3 to 10
representatives become lead packages; `excluded-leads.json` lists every other site with its representative, and the
report counts them as not individually reviewed
([repeated patterns](../architecture/inference-security-review.md)).
To verify on a second model, add a profile and point the verifier role at it:

```toml
[jobs.job_inference_security_review.settings.models.verifier]
provider = "claude-cli"
model = "<a model other than the red roles' model>"
reasoning = "high"
max_input_tokens = 32000
max_output_tokens = 8000
max_queries = 40
max_turns = 12
timeout_seconds = "detailed_model"

[jobs.job_inference_security_review.settings.roles.independent_verifier]
workers = 4
model_profile = "verifier"
require_distinct_from_roles = ["hypothesis_hunter", "red_team_analyst", "blue_team_refuter"]
```

The red roles (`hypothesis_hunter`, `red_team_analyst`) keep using `default` unless they have their
own entries. The verifier's model must pass `job_model_connectivity` like any other.
Changing the verifier's profile changes the verifier cells' fingerprints. The job runs again as a
whole, so red and blue cells run again too. Setting `require_distinct_model_for_ship_blocking = false` publishes
same-model findings as `ship_blocking` and removes the warning. Do that only on purpose: it gives
up the decision 2 safeguard.

## Bounded Hunt Club

The named unit `publication.compare_approved_questions` runs **after** `publication.publish_claim_ledger`
and **before** `publication.publish_handoff` in the direct and Dagster graphs. Dagster assigns
the comparison to the existing `inference_teams` pool, not the lifecycle publisher. With no
register the unit reports `SKIPPED_POLICY`, creates no club artifacts and makes no model calls.
Previously sealed handoffs remain readable. New execution uses the matching source and typed
job recipe; do not retrofit the task or register into an old frozen configuration.

Use this optional, finite review when the owner has questions **before** the inference job
starts. Omit `jobs.job_inference_security_review.settings.bounded_club` for ordinary review.
No target file, environment variable, run-local drop folder or capacity overlay can add work.
An approval ID records the operator's attestation through the trusted configuration; it is
not a digital signature or a grant from target-authored text. Never edit a frozen run to add a card.

Prepare the following fields in the primary job settings. Copy actual selectors from an
authorized package/manifest inventory for the assessed snapshot; titles and filenames are not
evidence identities. A different snapshot is a hard error. A source that never made it into a
package remains a gap, not an invitation to read the target.

| Record | Fields and semantics |
|---|---|
| Register | `target_snapshot`, `approved_by`, `approval_id`, `max_questions` (0–128), `questions` (ordered, at most 128), `nominations` (at most 512). Zero capacity is a recorded deferral. |
| Question | `question_id`, exact logical `operation_id`, neutral `predicate`, `binding` (the package's `build_unit_id` or `source_only`), exact `partition_key`, `deciding_fact`, `countercase`, `supplier`, distinct `evidence_ids` (1–32), `approved` (boolean). Optional `preconditions` distinguish questions that apply under different circumstances. Optional `claim_id` must exist in the sealed ledger; omit for pre-claim work. A build-unit match is not an attestation about a deployment. |
| Nomination | `nomination_id`, `origin` (`scanner`, `derived`, `owner`), `producer`, `basis_ids`, `status`, `reason`. For `linked`, name one registered `question_id`; omit it for `unmapped` or `excluded`. A scanner needs its observation, a derived nomination two different anchors, an owner nomination may have no prior anchors. Put selection lineage in `reason`; a comparison does not prove independence of its sources. |

For example, the same receipt writer can have an alert `S1` and a derived contract/test
nomination `D1`, both **linked to one** `question_id = "utc-writer"`. An owner who merely approves
the question is not a third origin. Set the predicate to whether persisted timestamps use UTC,
the countercase to preserving a local offset, and the supplier to the owner of the writer
binding. For a single admitted alert the partition key is `lead/<actual observation identity>`;
clustered packages and hunt partitions have different exact keys. Use the real `asr:...`
identities from the same package; `S1`/`D1` here are nomination names, not evidence IDs.

The application verifies the run, manifest, package, scope and requested identities, then
prepares only the approved, nontruncated source rows from the existing scoped package view.
An available index, an indirect control summary or a grant without a usable excerpt is not
disclosed deciding evidence. A scanner nomination must match an admitted finding-lead menu.
The comparison gets at most one model turn and **zero worker retrieval requests**. Compare
apparent support with the approved countercase. A property supported for this scope, a
supported mismatch, no supported conclusion, and a blocked question are different answers.
The unit uses remaining team-package and shared inference budgets, not a second allowance;
capacity exhaustion, missing source, an unapproved card, a failed provider or an answer that stays
invalid after its repairs are not answers: that question stays unsettled, and the job goes on.

Use the read-only operator command on an **already accepted** run:

```sh
python -m appsec_review.observability.findings bounded-club --run "$RUN"
python -m appsec_review.observability.findings bounded-club --run "$RUN" --question utc-writer
```

The summary counts all submitted nominations and canonical questions, including deferrals. It
does not measure whole-repository coverage or label a scanner miss. The question view verifies
the accepted report, frozen intake, card and outcome hashes; shows source locators and the
missing fact/supplier; and retains every original nomination. “Prepared” is not “included in
a dispatch”; neither means the model attended to a row or cited it. The optional
`bounded_comparator` role uses the normal model-profile selection (the default profile unless
configured explicitly); it has no tool grants. Decisive answers cite the disclosed lines for
the deciding fact and countercase. Quotes are checked against the actual packet; the operator
outcome retains their locators and digests rather than reprinting source. The separate
`hunter_activity` feature is **not required**. A historical handoff without a club returns
`available: false`; an altered or absent referenced record fails verification.

For a mismatch, review the protected `awaiting_human_review` referral and citations. The
explicitly linked claim, if present, retains the state and ledger head shown; no claim was
created, confirmed or queued for further verification by this comparison. Any further evidence
or verification requires separate owner admission under the existing review process. The
intake and numbered cards/outcomes are write-once under the inference attempt's
`artifacts/bounded-club/`. If a worker or publication fails there is no accepted club report;
do not salvage a card, redispatch in place, or replace the accepted pointer. Use ordinary
whole-job recovery only when separately authorized.

## The hunting campaign plan

Review protocol v3 section 4 (D20 to D25; T-5030) makes hunting a campaign over **areas** of the attack
surface. The first piece is implemented: a frontier model defines and divides the hunters' work, and the
application keeps the partition honest. `packages.plan_hunt_campaign` (`review/hunt_plan.py`) runs before
both package-assembly tasks:

1. **The briefs.** The application builds bounded, deterministic attack-surface briefs from accepted data only, as
   many as it takes to show everything, highest risk first: components and stack facts, first-party files with
   review-prioritization points, hotspot points, lead density (admitted, excluded and other leads), collation facets
   and threat tags, the lines the threat model names as an authentication or key step (`model_checks`, with the
   interactions they belong to and what they prove), the functions of the accepted graph symbols that have a signal of their own (names and lines, with sink, entry-point
   and lead counts), the entry points with their source class, and the hunt units the rank produced (`candidate_units`, with
   `hunted_by_rank`). Everything is listed under short ids (`F` files, `N` functions, `E` entry points, `U` units); no
   target text beyond paths, names and lines reaches the planner; the text of `model_checks` is the threat model's own. `hunting.brief_bounds` (`max_functions`,
   `max_files`, `max_leads`) is the size of one brief; what does not fit goes into the next one. They are written as
   `hunt-brief.json`, `hunt-brief-002.json` and so on beside the plan.

   A function is listed when it has a sink, an entry point, a lead on its first line or a `model_checks` line; a
   scanner-blind brief knows no leads, so a lead lists nothing there. The other functions are counted in their file's
   row: `functions` is the file's total and `functions_without_signal` the part that is not listed. Every file with
   any function or other signal still has a row, and every entry point is listed. The `hunt_brief` accounting covers
   the listed and the counted functions; `omitted.functions` counts only what a bound cut off. In the plan's brief
   counts these are `functions`, `functions_counted_only` and `omitted_functions`.
2. **The planner.** The `hunt_planner` role (persona `generalist`, model profile `hunting.planner_profile`,
   `models.planner`: Sonnet in dev, Fable in prod, `max_queries = 0`) answers `hunting-campaign-plan/1` in one
   tool-free turn plus one repair turn per brief: `areas[]` with `area_id`, `title`, `mission`, `weakness_classes`
   (the closed `security_predicate` vocabulary), `priority`, `agents`, `files`, `functions`, `entry_points`
   and `rationale`; `unassigned[]` with a reason each; `gaps[]`.
3. **Validation.** Every function and entry point of the brief must be in exactly one area or unassigned;
   an id the brief did not list is refused with feedback and, on the repair turn, dropped from the area
   (never the area) and recorded in the plan's `notes`; a double assignment keeps the first area; an omitted
   id joins `unassigned` as `planner_omitted`. The functions a brief only counts follow their file: into the first
   area that names it, else into the area with most of its listed functions and entry points, where the plan keeps
   them as `counted_functions`. A file that has only such functions and is in no area is recorded as unassigned and
   noted; the answer is not refused for it. Agent counts are clamped to `hunting.agents` in priority
   order; areas beyond the budget or an integer `hunting.max_areas` stay in the plan as `not_reached`, and their
   units are hunted after the reached areas. A plan that
   assigns nothing, or fails validation on both turns, or hits a model problem, falls back to the rank with
   the named gap `hunt_plan_unavailable:<code>` (`empty_plan`, `invalid_output`, `timeout`, `budget`,
   `provider_error`). The result is `hunt-plan.json` (`appsec-review/hunt-plan/1`: status `planned`,
   `fallback` or `disabled`, `plan_id`, the resolved areas, unassigned identities, attempts and notes).
4. **Selection.** Both assembly tasks read the plan. A unit belongs to the reached area holding most of its listed functions
   and entry points (ties to the higher priority), else to the first area naming one of its files; hunted units are
   ordered by area priority then rank, and the units outside every reached area follow in rank order, so the plan
   decides the order and never leaves a unit out. Only an integer `lanes.hunt_max_units` does. Every planned hunt
   package carries its area's mission, weakness classes and the functions and entry points of that unit as
   `campaign_area` (shown to the hunters in the package view as routing context, never evidence); the unit menu shape
   is unchanged, so hunters, triage and the scorecard keep working. A unit beyond an integer `hunt_max_units` is
   waiting in the lane's accounting, with the gap `beyond_hunt_max_units:<area>`; the coverage matrix and the
   completeness gaps carry the same reason, and `excluded-leads.json`'s `hunted` flags reflect plan membership. The
   lane documents (`lead-packages.json`, `hunt-packages.json`) record the plan id, status, areas reached and not
   reached, agents and unassigned count under `hunt_plan`; `scripts/cell-outcomes.py` lists the planner under the
   `hunt_planner` role.

Settings:

```toml
[jobs.job_inference_security_review.settings.hunting]
enabled = true          # false: the rank alone orders the hunt units
agents = 4              # the agent budget the plan's counts are clamped to
max_areas = "all"       # or an integer: areas beyond it are not_reached, their units are hunted last
planner_profile = "planner"
[jobs.job_inference_security_review.settings.hunting.brief_bounds]
max_functions = 400
max_files = 120
max_leads = 60
```

Not implemented yet (the follow-on of T-5030): the campaign cell runtime with a wall deadline and token budget
in place of the four-turn cap, incremental filing of hypotheses, and the receipt-derived coverage ledger. The
`agents` count therefore sizes the plan, not a pool of long-running agents; hunt cells still run as today.
Coverage is derived from hunt cells and their receipts, never from the plan.

## Capacity and local runs

`[...settings.teams].review_teams` is **3 in dev, `"auto"` in copilot-dev and 7 in the production profiles**.
A number counts teams **per lane**, not for the whole run, and limits neither individual model calls nor all runs
on a host. `CrossLaneTeamSemaphore` turns it into places for teams:

| `review_teams` | Each lane while both run | Both lanes together, or one lane once the other has finished |
| --- | --- | --- |
| Rule | the number, at most 4 | twice the number, at most 8 |
| 1 | 1 | 2 |
| 3 (dev) | 3 | 6 |
| 7 (production) | 4 | 8 |

A lane keeps its own places until it has finished, even when it has no package left to start, and any number from 4 up
gives the same places. With `APPSEC_REVIEW_REDUCED_CONCURRENCY=1` each lane has 1 place and the run 2.

With `"auto"` the [shared dispatcher](job-tuning.md#how-many-calls-and-workers-run-at-once)
starts another team whenever a model call can be made and enough memory is free for the next package; one package per
lane is always open. The shipped team settings are `red_per_team = 1`, `blue_per_team = 1` and
`verifier_per_team = 1`; widths are not logical task counts (see
[effective assignments](#effective-production-assignments-and-bounds)). To run one team per lane locally, two in
total, without editing the checked-in file, supply a capacity overlay:

```toml
# local-capacity.toml
[jobs.job_inference_security_review.settings.teams]
review_teams = 1
```

Set `APPSEC_REVIEW_CONFIG_OVERLAY=local-capacity.toml`, pass `overlay=` to `load_config`, or choose an
overlay under `test/acceptance` for one Dagster run with `scripts/review-start --overlay`. The
overlay may set only `review_teams`, `[...settings.result_cache]` (see [Blue result memo](#blue-result-memo)),
`orchestration.dagster.pools.*`, `review_policy.resources.*` (the host resource budget),
`host_disk.*` ([the drive below a WSL disk](poc-generation.md#the-drive-below-a-wsl-disk)) and
`review_policy.releases.*` (the host's [component release IDs](performance-assurance.md#operator-declared-releases),
which are not capacity and do change release-bound identities); any other key is rejected.
It is recorded as its own hashed layer in the run's configuration manifest. Team capacity is
excluded from semantic cell fingerprints; unchanged cells may be reused when the remaining
admission bindings permit it. This is not a guarantee of identical fresh model answers or
completion under different contention and exhausted budgets.

[`test/acceptance/prod-capacity-overlay.toml`](../../test/acceptance/prod-capacity-overlay.toml)
raises `io_slots` to 4 and the Dagster `scanner` pool to 4 for production hosts; the checked-in
default stays at one slot. [`test/acceptance/WSOLLERS1-capacity-overlay.toml`](../../test/acceptance/WSOLLERS1-capacity-overlay.toml)
sizes `review_teams` (`6`, so 4 per lane and 8 in total), `io_slots` (`4`) and Dagster pools (`scanner = 4`, `cpp_build = 2`,
`cpp_analysis = 4`, `inference_teams = 2`) for the `WSOLLERS1` systemd cgroup-v2 envelope
documented in [`deploy/dagster/README.md`](../../deploy/dagster/README.md#native-wsl-review-host-limits).
See [performance assurance](performance-assurance.md) for its limits.
`prod-capacity-overlay.toml` leaves the selected profile's team count unchanged, so prod and copilot-prod keep
`review_teams = 7`: 4 teams per lane and 8 in total.

`max_output_tokens` is a per-call cap checked after the reply has been received and parsed, so the reply
exists when it trips. Where the provider applies the limit itself, a longer reply is cut off before that
check ([model limits](../architecture/bounded-worker-execution.md)). A **final** turn over the cap is expanded and validated exactly like an in-cap final:
the cell's status follows the answer's validation, and the cell records a `budget_gap`
`model_token_cap: final turn used N of M output tokens` on itself, which reaches its attempt receipt and the
lane ledger. A **retrieve** turn over the cap ends the cell as before (`cell_budget_exceeded:cell_token_cap`,
never retried) and records the same gap text for the turn. The model-execution receipt of the call still
records `model_token_cap` as a failed call, and the whole-cell and job budgets are charged the actual usage;
only the consequence for a reply that already exists changed (run 2026-11-16-0005 lost 5 complete hunter
finals this way). A request over `max_input_tokens` is a token-cap
timeout; the Copilot runtime refuses it without sending it.
[`test/acceptance/smoke-capacity-overlay.toml`](../../test/acceptance/smoke-capacity-overlay.toml) is the
capacity for a [smoke-target](test-targets.md#smoke-runs) review under `dev`: 8 review teams, the
`inference_teams` pool at 2 so both lane units run, and prod's four I/O slots and scanner pool of 4.
It changes no model, package or budget setting; the dev job budget (48,000,000 output tokens) still
bounds a smoke run, and exhausting it records budget gaps, not a failure.
Profile defaults are applied before capacity overlays, and the final resolved settings are frozen
per run. Existing overlays are not silently overwritten.

## Routing, follow-up rounds, and coverage

Stack selection uses accepted package-scoped language and component tags, indexed build/interface
facts, and normalized build-command facts. Lead packages include source/component tag assignments
under the same context bounds as hunt packages. Missing facts select a generic profile with a
routing gap; a language alone is not evidence that a managed-language scope is a service.

The collation pass (T-5008, [design](../architecture/collation-pass.md)) changes what a hunt unit
carries and how it is routed: the unit context gains the unit's facet tags, its component's
target class and facet-derived hunt obligations; `route_stack` reads `mechanism:*` facets so a
managed-language scope with an HTTP or RPC listener selects its service stack without a
`component:*` tag; personas may cover facets; `hunt_panel` tries `entry_down` first on a
`trust:user-tainted` unit; and `ranking.facet_exposure`/`ranking.facet_trust` weight exposed,
tainted units (`review-unit-rank/6`). All of these are implemented; the hunt view shows the facets,
target classes and derived obligations under `facets` as closed ids.

Teams run package-local follow-up rounds up to `rounds.max_rounds`. Each round applies the existing
deterministic R5 evidence policy and R6 verifier-independence checks to accumulated evidence.
`known_claims` contains only supported/confirmed claims; `variant` hunting is enabled from round 1
only with confirmed, in-scope, re-resolvable seeds. Proposed-only hypotheses and red chain seeds
never become accepted variant seeds. Every seed records its adjudication, policy hash, and counted
evidence. Round index, prior identities, seed evidence, pending requests, and the package's claim
allocation enter cell fingerprints. Repeating a claim does not add a second proposal to the ledger.

`stable_rounds_required` counts consecutive rounds without a change to deterministic states,
predicate outcomes, or semantic evidence; a new actor/receipt ID is not new evidence.
`max_active_claims` is the number of claims a lane may hold open while it judges them: with that many open, no new
package starts until some are judged. It never refuses a claim. The per-package claim numbers are batch sizes: a
package's best supported claims are judged first, its further claims follow behind the first batches of the other
packages. A team-package reservation covers all its rounds, while every actual model turn/token/retrieval charge
continues to consume the original shared job budget. Token, turn, query and time limits are not increased.

The lane artifact records round summaries, stable-round counts, accepted seeds, and the stop reason.
Round/usage cutoffs, missing seed sources, omitted strategies/specialists, and unresolved evidence
requests are named gaps. Bounded evidence requests are re-presented to discovery cells as questions
with scope labels, not accepted claims or worker instructions. Requests without a verified resolution
close unsatisfied, including explicit specialist referrals; no automatic worker delegation occurs.
Follow-up fulfillment consumes canonical `obligation_id`/`question` requests and accepted retrieval
`identity`/`location` rows. Delivered citations retain the obligation identity, exact source mapping,
accepted shard and manifest hashes, a hash of the returned row, and retrieval coverage/truncation
qualifications. Only package entities may be delivered. A delivered citation is not proof that its
obligation is satisfied; missing evidence and request cutoffs remain unfulfilled.
**Cross-package and cross-lane seed sharing is not implemented** and is explicitly reported as a gap.
Convergence is not a clean verdict.

The blind verifier receives `claim.hypothesis` with `condition` (the canonical security consequence),
`affected_labels`, `weakness_cwe`, and closed `preconditions`, alongside the claim ID and required
predicates. It independently reconstructs the alleged condition from evidence. This is not the red
worker's exact mechanism or statement: statement, argument, trigger, and rationale prose are withheld.

### Blue result memo

A claim repeated in a later round gets new blue cells that differ only by round, so they would ask the
model the same question again. The run-scoped blue result memo
([architecture](../architecture/inference-security-review.md#delta-driven-rounds-and-resumption)) reuses the
earlier answer instead:

```toml
[jobs.job_inference_security_review.settings.result_cache]
enabled = true
roles = ["blue_control", "blue_reachability"]   # blue tasks only; anything else is rejected
endpoint = "redis://result-cache:6379/0"        # Garnet (Redis protocol), no credentials in the URL
ttl_seconds = 604800                            # 60..2592000; Garnet expires entries
connect_timeout_seconds = 0.5                   # 0.05..10; connect and socket timeout
```

- **Scope.** Keys are prefixed `appsec-review:review-memo:<run_id>:`, so entries never cross runs
  but do survive resumed job attempts. Red, the blind verifier (R6) and the adjudication judge never
  use the memo, and neither does any cell without a claim.
- **Settings.** The table is capacity, not review semantics. It is excluded from the semantic
  settings hash, a capacity overlay may set it, and an absent table means off. The password, if
  any, comes from `APPSEC_RESULT_CACHE_PASSWORD`. It is never logged.
- **Fail-open.** A store that is unreachable, times out, or has no `redis` client turns every lookup
  into a miss and every write into a no-op. The first failure disables the memo for the rest of
  that job attempt and logs one `REVIEW_RESULT_CACHE_UNAVAILABLE` warning. The cell runs the model
  normally under the same evidence/validation contract; a fresh stochastic answer need not equal
  the cached answer. Cache unavailability itself is not a coverage gap.
- **Auditing.** A hit writes the cell's own receipt with `turns: []`, zero counts, and
  `reused_from = {cell_id, attempt, receipt_sha256, memo_key}`, which names the receipt of the model
  call that produced the result. A pointer that fails any check is a miss. The checks are: another
  cell in this run, matching hash, succeeded, not itself a memo reuse, same model and guidance, and
  revalidated citations.

## Review scope: source dispositions and stylistic observations

The review lanes reason only over **first-party** code, the code the target's developers own and can
change. Every accepted source file gets one disposition at `scope.accept_manifest`: `first_party`,
`vendored`, `sdk`, `generated` or `test`, derived from the target-relative POSIX globs under
`[jobs.job_inference_security_review.settings.source_dispositions]` (T-165). The classes are tested in
that order and the first match wins; an unmatched path, and a lead with no location, is first-party.
Glob semantics are those of the source-history filters (`src/appsec_review/path_globs.py`): `**/`
spans directories and a pattern without `/` matches the file name at any depth.

```toml
[jobs.job_inference_security_review.settings.source_dispositions]
vendored = ["**/third_party/**", "**/vendor/**", "**/node_modules/**", "**/external/**", "**/extern/**"]
sdk = ["**/sdk/**", "**/sdks/**"]
generated = ["**/generated/**", "**/gen/**", "*.pb.go", "*_pb2.py", "*.pb.cc", "*.pb.h", "*.min.js"]
test = ["**/test/**", "**/tests/**", "**/spec/**", "**/__tests__/**", "test_*", "*_test.*", "*Test.java"]
```

The effect is a scope decision, never a coverage gap:

- `collect_leads` normalizes every observation as before, then `lead_families.scope_leads` moves a lead
  located in a non-first-party file to `LeadCollection.excluded` with the disposition as its reason.
  Excluded leads are never triaged, admitted to lane A or listed in a hunt menu.
- `build_units` partitions first-party files only; a vendored file inside a component never becomes a
  unit member or a hunt package `scope.source_ids` entry, and `_Assembler.hunts` fails the membership
  gate if one ever does.
- Scanners, indexes and `job_dependency_intelligence` still cover the whole target. The vendored code
  remains queryable evidence and inventoried as a dependency; T-166 checks whether first-party code
  reaches vendored code named by an advisory. `[exclusions]` is the separate, blunter tool that removes
  paths from analysis altogether.

Stylistic observations are filtered the same way (T-167). A rule class under
`[[jobs.job_inference_security_review.settings.lead_filters.stylistic]]` names a scanner (id or glob) and
the native severities and/or rule-id globs of its style, readability, performance or portability checks;
a first-party observation matching a class is recorded as `not_admitted` with reason `stylistic`. The
shipped default names cppcheck `style`, `performance`, `portability` and `information` (the
`unusedStructMember`, `variableScope`, `constVariablePointer`, `constParameterPointer` and
`unreadVariable` family). A few classes are built in (`BUILTIN_STYLISTIC_CLASSES`) and need no setting:
cppcheck's own parse failures (`unknownMacro`, `internalAstError`, `syntaxError`), Infer's unnecessary-copy
checks, and CodeQL CERT C++ rules whose level `error` is a compliance level, such as
`one-definition-rule-not-obeyed`. CodeQL rules named in the [rule triage](codeql-rule-triage.md) are not run,
so they need no filter here. The observation stays in the observations index and in scanner coverage. The
`appsec-review.review-signal.sink.*` Semgrep rules are sink nominations, kept as `info` hunt hints and
not stylistic; Semgrep rule metadata is not indexed, so a Semgrep class names rule ids.

The filter is the second line of defence for cppcheck. Since T-5018 the scanner's own profile,
`[jobs.job_evidence_collection.steps.source_sast.tasks.cppcheck_scan.settings]`, enables `warning` only,
so the style families are not scanned, normalised, indexed or counted in the first place
([evidence collection](job_evidence_collection.md#source_sast)); the stylistic class still applies when an
operator widens that profile in the recipe.

```toml
[[jobs.job_inference_security_review.settings.lead_filters.stylistic]]
scanner = "tool-cppcheck"
native_severities = ["style", "performance", "portability", "information"]
```

Both tables are semantic: changing them changes the lead set, the units and every fingerprint derived
from the settings. A run shows what was left out in the package manifest: `admission` lists every
excluded lead as `not_admitted` with `residual_coverage: outside_review_scope` and `exclusion` naming
the disposition or `stylistic`; `counts.dispositions.files` counts accepted source files per disposition
and `counts.dispositions.leads` counts leads kept (`first_party`) and excluded per reason;
`source_dispositions` records the globs. The accepted-scope evidence map carries the same file counts.

One exclusion needs no setting: a `generic-api-key` hit whose retained scanner result shows a name without
quotes in program source (`keyForward = K_ARROW_UP`) is no secret and gets `exclusion: ordinary_code` with
the reason in `exclusion_detail`; it is counted in `counts.dispositions.leads` only when there is one.
Quoted values, also as a macro or function argument or in a self-test, values in configuration files and
hits whose scanner result cannot be read stay secret leads.

## Opt-in medium/low exploration

Every shipped production profile, `copilot-dev` and its variants enable bounded medium/low
exploration:

```toml
[jobs.job_inference_security_review.settings.lanes]
exploration_enabled = true
exploration_reserve = 20
```

`dev` and the two fast-triage profiles leave it off: `exploration_enabled = false`,
`exploration_reserve = 1`. Selecting production is still explicit; the default profile is `dev`.
This supersedes the earlier decision to leave production exploration disabled.

`exploration_reserve`
limits the number of otherwise unadmitted medium/low lead packages. Admission alternates medium,
low, medium, low, sorting by accepted lead identity within each severity. These packages use
reserved slots **inside** the existing lead-lane
allocation and total team-package budget, not additional capacity. Critical/high/unknown and KEV
admission remain unchanged; unknown is uncertainty, not low urgency. Informational leads are not
admitted by this option. A profile may change these two settings; a capacity overlay may not.
The 20-slot reserve permits **10 medium and 10 low** when both are plentiful; if one population
is scarce, the other uses the unused slots (for example, 2 medium plus 18 low). Within the
lead-lane launch allocation, exploratory packages precede ordinary ranked packages and again
alternate medium/low, preserving both opportunities even when later claim or package cutoffs
leave fewer than 20 slots. With one slot only, medium wins the tie; with at least two slots and
both populations, each gets an opportunity. No severity is guaranteed completion after usage
exhaustion or worker failure. This does not enable exhaustive medium/low coverage.
Production's `"all"` package budget does not remove the exploration limit.

Package manifests record every lead's admission, reasons, and residual coverage, including reserve
cutoffs and disabled exploration. Lane artifacts record exploratory packages as explored or not
launched. The deterministic completeness artifact includes this admission inventory, expected
specialists, and exploration outcomes. A successful cell covers only its actual lens, not every
expected specialist or strategy, and does not mean the package is defect-free.

### Effective production assignments and bounds

Exploration and follow-ups run inside `job_inference_security_review` (Dagster
`inference_security_review`); there is no separate exploration job, pool, model, or persona.
The resolved profiles use `max_rounds = 1` (round 0), `stable_rounds_required = 1`,
and `max_attack_chains = "all"`. Lead/hunt claims are judged in batches of 3/5 per package, and every review unit is
hunted (`hunt_max_units = "all"`). Variant hunting has no additional
enable flag, but the shipped one-round limit does not reach it: if later rounds are configured,
round 1+ selects it only after that same hunt package produces confirmed R5/R6 seeds.
With `max_rounds = 1` a package gives back its views and entity lists as soon as its last claim is settled. With more
rounds the review uses its round-based path, which keeps them until the lane ends, so the job's memory grows with every
package; don't raise the setting for a large target before that path releases them too.
Lead follow-ups receive accepted known claims but do not become hunt-lane variant workers.

The following assignments apply to the initial and subsequent rounds, including exploratory leads:

| Work / role | Model profile and reasoning | Persona / stack | Runtime skills |
| --- | --- | --- | --- |
| Lead lenses `lead_red_stack`, `lead_red_preconditions`, `lead_red_failure_modes` / `red_team_analyst` | `default`, high | Lead-routed persona and accepted package stack | `generative-investigation` |
| Hunt `variant`, `sink_up`, `entry_down`, `persona_sweep` / `hypothesis_hunter` | `default`, high | Ranked hunt-panel persona and accepted package stack | `generative-investigation` |
| Hunt `control_gap` / `hypothesis_hunter` | `default`, high | Ranked hunt-panel persona and accepted package stack | `generative-investigation`, `effective-control-verification` |
| `blue_control`, `blue_reachability` / `blue_team_refuter` | `default`, high (`blue` in `prod` and in the fast-triage, hybrid, neon and Opus 5.6 profiles) | Proposing claim's persona and package stack | `effective-control-verification` |
| `blind_verifier` / `independent_verifier` | Every profile of `verification.independent_verifiers`, else the one named by `roles.independent_verifier.model_profile`: `verifier` in development and `prod`, `strong` in `copilot-prod` and `copilot-carbon-prod`; high | Proposing claim's persona and package stack | `predicate-verification` |
| `adjudicate_claim` / `adjudication_judge` | `default` (development), `strong` (all production profiles), high | `generalist` and package stack, with blinded A/B sides | `conflict-resolution` |
| Upstream `triage.lead_severity` / `lead_triager` | `triage`, medium (high for Carbon) | Lean governing-rule/role/task bundle; no routed persona or stack | None |
| Upstream `triage.lead_severity` / `lead_triager`, first check | `first_check`, medium; a cheap model in every profile: Haiku, in `copilot-dev` `gemini-4-hydrogen` with Haiku as its outage model | Lean governing-rule/role/task bundle; no routed persona or stack | None |
| [Score before vetting](../architecture/inference-security-review.md#score-before-vetting) / `lead_triager` | the profile named by `pre_vetting.model_profile`, by default `first_check` | Lean governing-rule/role/task bundle; no routed persona or stack | None |

For dev, `default` and `triage` use `claude-haiku-5-5`, while `verifier` uses `claude-sonnet-5-5`.
For `prod`, `default`, `triage` and `strong` all use `claude-fable-5-2` through `claude-cli`;
`blue` uses `claude-sonnet-5-5` and `verifier` uses `claude-opus-5-5`.
For `copilot-prod`, the provider is `copilot-sdk`: `default` and `triage` use
`claude-sonnet-5.5`, and `strong` uses `claude-opus-5.5`; its inherited hunt planner still uses
Claude CLI/Sonnet. Carbon explicitly selects `copilot-sdk` / `gemini-4-carbon` at high reasoning
for every model profile. These are configured identities, not a
claim of model availability. Same-model production verification remains subject to the existing
distinct-verification ship-block qualification; no configuration or policy is changed here.
The judge does not replace independent
verification or set claim state. It is enabled for every red-affirmed claim (`when = "all"`,
one judge per claim).

Lead routing uses the first sorted lead CWE, then accepted location tags; no match uses
`generalist` with a routing gap. The registered specialist personas are `authentication_session`,
`authorization_access_control`, `cryptography_data_protection`, `mobile_platform`,
`build_supply_chain`, `memory_safety_native`, `injection_interpreters`, `parsing_deserialization`,
`network_api_surface`, `filesystem_resources`, `business_logic_abuse`, `ci_cd_pipeline`, and
`cloud_container_deployment`. Hunt routing ranks accepted tag coverage and falls back through
`business_logic_abuse`, `generalist`, then remaining specialists. These are dynamic assignments,
not a promise to schedule every specialist.

Stack routing chooses mobile (`android`, `ios`), `wasm`, C/C++
(`c_systems_embedded`, `cpp_rpc_service`, `cpp_native_service`), managed services
(`jvm_service`, `dotnet_service`, `go_service`, `rust_service`, `python_service`, `node_web`,
`php_web`), `ci_pipeline`, `iac_kubernetes`, or `generic`, in the accepted-fact order described
above. Missing facts and omitted specialists remain gaps. A three-cell hunt panel prioritizes
`sink_up`, `entry_down`, `control_gap` in round 0; round 1+ inserts `variant` first, leaving
`control_gap` outside the three-slot panel. Missing required sources fall back to `persona_sweep`
and record a gap. This change does not enable the OWASP job to supply control-gap evidence.

All review cells additionally receive `binary-evidence` when the accepted retrieval manifest
includes a configured binary shard, not merely a coverage-only shard. These skills are registered
under `pipeline/guidance/registry.json`, loaded by `load_runtime_skill`, rendered into the
role/task bundle and hash-pinned under the run's guidance directory. Skills are not assigned to
concurrency pools or discovered from worker installations.

| Job units | Dagster pool | Effective checked-in capacity |
| --- | --- | --- |
| `lead_review.teams`, `hunt_review.teams` | `inference_teams` | 2 lane units; the run's team semaphore permits 8 prod / 6 dev teams, 4 / 3 per lane while both run |
| `scope.*`, `triage.*`, `packages.*`, `merge.*`, `adjudicate.*`, `completeness.*` | `application` | No explicit pool limit in the checked-in base; job workers and Dagster `max_concurrent` are both 8 |
| `scoring.score_claims` | `inference_score` | 4; deterministic scoring, not another model worker |
| `publication.*` | `lifecycle` | 1 |

Worker capacity and logical tasks are different:

| Setting | Runtime effect |
| --- | --- |
| `teams.red_per_team` | Discovery executor width and maximum discovery cells; lane A takes this prefix of the three fixed lenses, lane B takes the routed panel. Values above three do not invent additional lead lenses. |
| `teams.blue_per_team` | Zero disables blue cells. Any positive value commissions **both** `blue_control` and `blue_reachability` for each admitted claim; the value contributes slots to the shared review executor. |
| `teams.verifier_per_team` | Contributes slots to that same executor; it does not set the number of verifiers: each admitted claim gets one blind-verifier task for each entry of `independent_verifiers`, one when that is not set. |
| `roles.independent_verifier.workers` | No separate executor or task multiplicity in this handler; the effective review width is `blue_per_team + verifier_per_team`, larger with more `independent_verifiers`. |
| `roles.adjudication_judge.judges_per_claim` / `.workers` | Selected judge tasks per claim / per-team judge executor width, capped by available judge tasks. |

The checked-in dev and production team recipes inherit `red_per_team = 1`,
`blue_per_team = 1`, `verifier_per_team = 1`: one discovery cell, then a two-slot executor serving
three logical tasks per admitted claim. The judge phase permits up to four workers per team.
Capacity overlays can change team/pool capacity but do not enable exploration. These descriptions
preserve the existing typed configuration; they do not redefine worker settings as task counts.

With a number, both lanes take their team places from the same run-owned kernel-lock semaphore, each from its
own part of it. With `review_teams = 7` each lane has four of the eight places; a lane gets all eight only
after the other lane has finished ([the rule](#capacity-and-local-runs)). The Dagster pool stays at two
lane units, not eight; the existing eight-unit job/executor bounds do not cap their internal
model calls. The shared dispatcher can hold calls back when memory, load, rate limits or response times
call for it. It holds back new packages for lack of memory only with `"auto"`.
At full utilization, discovery permits up to 8 production / 6 development concurrent model calls.
In a review with more than one round a team keeps its place for the whole package, so the blue/verifier phases
permit up to 16 / 12, and judge-heavy phases up to 32 / 24 because each team can have four judges in flight.
In the shipped one-round review a team holds its place only for discovery and reanalysis. Checking and judging
claims run outside the team places; `resolve_streaming_max_inflight` and the lane's worker counts limit them, so
the calls of these phases are not bounded by `review_teams` alone. All these numbers are upper bounds:
per-package claim caps or available work may reduce concurrency.
Provider rate limits, CPU/memory, explicit capacity overlays, or the semaphore's one-hour wait
bound can still reduce achieved throughput. Multiple simultaneous runs have separate team
semaphores and therefore add to host/provider demand. More teams can consume the unchanged
usage budget sooner; in-flight calls are still charged if they finish after a ceiling is reached.

In `prod`, `default` and `strong` have 200,000 input tokens, 64,000 output tokens, 60 retrieval queries and 16 turns
per cell. `triage` is tool-free: 64,000 input, 16,000 output and one turn. `copilot-prod`, `copilot-carbon-prod`, the
Astra and Opus 5.5 production profiles and the Copilot development profiles set 800,000 input and 256,000 output tokens
for these model profiles. One review call may take `detailed_model` (1,800 s), one triage or first-check call
`quick_model` (900 s), unless a profile sets its own deadline. The shared review totals (model turns, tokens, retrieval
queries) are `"all"` in the base recipe and `copilot-dev`: they follow the queued work. The other profiles set explicit
ceilings, listed below; work a ceiling leaves out is recorded as waiting and the job completes with gaps. No profile
except the two fast-triage profiles limits the total time; the stage ends when nothing has finished for
`stage_stall_seconds`. Follow-ups consume the same totals, not a fresh budget each round.

### Resolved coverage limits and cutoffs

| Setting | dev | `prod` | Copilot production profiles, `copilot-dev` and its variants |
| --- | --- | --- | --- |
| `review_teams` | 3 | 7 | 7 (`"auto"` in `copilot-dev`) |
| Concurrent teams per run (per lane while both run) | 6 (3) | 8 (4) | 8 (4); `copilot-dev` as capacity allows |
| Medium/low exploration | Off (reserve 1 inactive) | On, reserve 20, alternating medium/low | On, reserve 20, alternating medium/low |
| Claims a lane holds open at a time | 10,000 | 1,000 | 1,000 |
| Team-package budget | 200 | `"all"` | `"all"` |
| Rounds / stable rounds required | 1 / 1 | 1 / 1 | 1 / 1 |
| Lead / hunt claims per package judged in one batch | 3 / 5 | 3 / 5 | 3 / 5 |
| Hunt units / attack-chain pairs / attack chains | `"all"` | `"all"` | `"all"` |
| Model turns / retrieval queries | `"all"` / `"all"` | `"all"` in `copilot-dev`; 100,000 / 400,000 in the others | 60,000 / 200,000 in `prod`; 100,000 / 400,000 in the others |
| Input / output tokens | `"all"` / `"all"` | `"all"` in `copilot-dev`; 10,000,000,000 / 1,000,000,000 in the others | 600,000,000 / 60,000,000 in `prod`; 10,000,000,000 / 1,000,000,000 in the others |
| Limit on the total time | none | none | none |

`budgets.timeout_seconds = 0` means no total time limit. A stage still ends when nothing in it has
finished for `budgets.stage_stall_seconds` (`stage_stall`, 7,200 s). The two fast-triage profiles
are smaller: 4 teams, 200 claims, 40 team packages, 1,500 turns and a total of 2,700 seconds.

The reusable Astra/Gemini/Opus 5.5 profiles bind
all model slots uniformly at high reasoning; same-model ship-blocking candidates remain pending
distinct verification. See [model comparisons](model-profiles.md#reusable-copilot-development-comparisons).

### Accounting

Each lane, the hunt plan and the attack chain stage work through a queue, highest risk first, and count it with
`runtime/work_accounting.py`: every item of the queue is `done`, `failed` or `waiting`, the three add up to the total,
and an item that is missing, counted twice or unknown fails the stage. The lane documents carry the result as
`accounting`, the attack chain manifest as `work_accounting`. While anything has failed or is waiting (an integer
ceiling, an exhausted budget, a package that could not be reviewed) the handoff names it in a gap and the job completes
with gaps, never as succeeded.

Cross-package/cross-lane seed sharing and automatic specialist delegation remain unimplemented.

These settings affect **future production runs** using the updated measured source. Frozen
settings on existing runs do not change. Focused offline tests resolve both production profiles
and exercise admission, scheduling, shared 3/7-team capacity, follow-up rounds, and confirmed-only local variants using
scripted inference. No paid/live model run, deployment, integration or acceptance run is implied;
provider availability and real-run behavior remain operator validation.

## Tuning scoring

Scoring is deterministic and runs only on `confirmed` and `supported` claims. The default provider
is `application_risk_matrix/3`. It rates `score-factors/2` factors, each derived from adjudicated,
re-resolved evidence: `verification`, `taint_path`, `attacker_control`, `guard_absent`,
`exposure`, `privilege`, `data_sensitivity`, `impact_class` (from the pinned MITRE catalog; see
"CWE impact classes" below) and `threat` (KEV only). The design section "Evidence-derived scoring
factors" lists every factor's scale and source. A factor with no
evidence is listed in the score package's `missing_factors`, with its reason in
`missing_factor_reasons`. It is unknown, never zero and never a low value.

`score-factors/2` adds the numeric-reasoning guardrail (`numeric-reasoning-guardrail/1`) to
`guard_absent`. When the claim's CWE is a numeric weakness, listed in `numeric-weakness-cwes/1`
(integer overflow, wrap, truncation and conversion, off-by-one, divide by zero, loop bounds, and
bounds-based buffer reads and writes such as CWE-190, CWE-120 and CWE-787), its guard is a range,
bound or overflow fact. That fact must come from a deterministic tool, so only `graph_fact` (a
guard or range fact) and `tool_observation` support count. `code_evidence` (cited source lines) does
not count. If a claim has only `code_evidence` support, `guard_absent` is missing. Its reason names
the guardrail, and the factor is never set to `code_evidence`. A counted value for such a claim
records `numeric_guardrail` and `numeric_cwe_table` in its `detail`. Other CWEs, and claims with no
CWE, are scored as before. To rate such a finding, export graph guard and range facts for its
language, or supply a tool observation that maps to `missing_or_ineffective_guard`.

### Missing factors: the interval

`application_risk_matrix/3` does not guess what a missing factor would have scored. It computes an
exploitability **interval**. The floor gives every missing factor its minimum points, the ceiling
gives it its maximum, and both ends are mapped through the same `bands`. Technical severity is then
looked up for the floor and for the ceiling:

| Floor and ceiling | `severity_assessment.assessment` | `technical_severity` |
|---|---|---|
| Same band, nothing missing among the scored factors | `complete` | that band |
| Same band, some factors missing but none could change it | `bounded` | that band |
| Different bands | `unrated` | `null`, with `severity_floor`, `severity_ceiling` and `unresolved_factors` |
| `impact_class` missing | `unrated` | `null`, no bounds |

Removing evidence therefore never lowers a rating. It can only move a finding from `complete` to
`bounded` to `unrated`.

**What to do about an unrated finding.** An unrated `confirmed` or `supported` finding is published
with ship-block status `decision_pending`, never `not_ship_blocking` (see "Ship-block status"). Read
the score package's `severity_assessment.unresolved_factors` and the reason each has in
`missing_factor_reasons`, then supply the missing evidence: export graph facts for the language so
`taint_path`, `attacker_control` and `guard_absent` reach higher values, supply accepted security
tags so `exposure` is known, or add a `cwe_impact_overrides` entry when `impact_class` is missing.
Rerun the review and the finding is rated. Do not lower `bands` or the points tables to make
findings rate: that hides the missing evidence instead of supplying it. If a factor is never
obtainable for your targets, set its table so every value gives the same points. It then adds no
width to the interval, which is a deliberate, reviewable statement that the factor does not
discriminate.

#### Rating a finding as if it is real

The checked-in configuration sets `scoring.assume_real = true`. The code default is `false`. With
`true`, the severity answers "how bad is this if the claim holds", and whether the claim holds stays
in the claim state:

- The `verification` factor counts as `confirmed`, also for a `supported` claim.
- A missing `attacker_control` counts as `direct_unclassified`. Every other missing exploitability
  factor counts as the lowest value of its scale.
- A claim whose CWE has no impact class gets one from the older CWE table, then from the claim's
  security predicate, then `medium`.

The rating is therefore a single band and the "Different bands" row above does not apply. The score
package still lists the missing factors, and it records an `assume_real` assumption for a claim that
is not confirmed or whose exploitability stays open. Severity stays `unrated` only when
`impact_class` is missing after these steps. Set `assume_real = false` to get the interval rule.

**Providers that are enabled but not implemented.** `cvss_v4`, `cvss_v31_compat` and
`ssvc_decision` can be listed in `scoring.enabled_providers`, but this build has no
implementation for them. They are not skipped silently: the scoring stage records one `score_gap`
per run for each (subject `provider:<name>`), the scores document lists them under
`unavailable_providers`, and they produce no score. Nothing in the ship-block policy reads them.

The model lives under
`[jobs.job_inference_security_review.settings.scoring.providers.application_risk_matrix]`:

```toml
[...providers.application_risk_matrix]
implementation = "application_risk_matrix/3"     # or "application_risk_matrix/1" (no model tables)

[...providers.application_risk_matrix.exploitability.points]
verification = { supported = 20, confirmed = 40 }
taint_path = { code_evidence = 10, tool_observation = 15, codeql_path_observation = 20, graph_dataflow_path = 25 }
attacker_control = { internal = 0, direct_unclassified = 10, local = 15, remote = 25 }
guard_absent = { code_evidence = 15, tool_observation = 15, graph_fact = 20 }
exposure = { local = 0, internal_network = 5, public = 10 }

[...providers.application_risk_matrix.exploitability.bands]
medium = 40                                      # total >= medium -> medium; >= high -> high
high = 75

[...providers.application_risk_matrix.environmental.points]
exposure = { local = 5, internal_network = 10, public = 30 }
privilege = { sandboxed = 0, elevated = 25 }
data_sensitivity = { sensitive = 20, secret = 30 }

[...providers.application_risk_matrix.environmental.bands]
medium = 25
high = 50

[...providers.application_risk_matrix.technical_severity]   # impact class x exploitability rating
critical = { low = "medium", medium = "high", high = "critical" }
high = { low = "low", medium = "medium", high = "high" }
medium = { low = "low", medium = "low", high = "medium" }
low = { low = "low", medium = "low", high = "low" }
```

How to tune it:

- **Weight a factor differently.** Change its points. A factor table must list every value on the
  factor's scale, and points must be integers in `[0, 1000]` that never decrease from the weakest
  to the strongest value. A dimension you set replaces that dimension's default whole: an
  `exploitability` or `environmental` table needs both `points` and `bands`, and its `points` must
  list every factor you still want. An omitted `exploitability`, `environmental` or
  `technical_severity` table keeps its default.
- **Move the band edges.** Change `bands.medium` and `bands.high`. Both are inclusive thresholds
  on the summed points, and `medium` must be below `high`.
- **Change what a band means.** Edit `technical_severity`. Rows are impact classes and columns are
  exploitability ratings; a band may never fall as either axis rises.
- **Change a CWE's impact.** Impact classes are derived from the run's pinned MITRE CWE catalog
  (below). To make an exception, add it to `[...settings.scoring.cwe_impact_overrides]`. The CWE
  class is one factor among many: it sets the severity row, while exploitability comes from the
  evidence.

`exploitability` may use `verification`, `taint_path`, `attacker_control`, `guard_absent`,
`exposure` and `privilege`. `environmental` may use `exposure`, `privilege` and
`data_sensitivity`. Validation rejects any other factor. `impact_class` sets the matrix row and
never carries points. `threat` (KEV) applies its fixed one-band raise and never carries points.
`epss` is not a factor: EPSS never changes a score and is not recorded in score packages.
Validation rejects a non-monotone model at load time, so stronger evidence can never lower a
rating.

### CWE impact classes

The `impact_class` factor follows `cwe-impact-derivation/1` (decision 11; the design section "CWE
impact class" has the full rule). Precedence is override, then derivation from the run's pinned
MITRE catalog, then a missing factor with its reason. Derivation reads each weakness's catalog
Common_Consequences, maps every technical impact to a class, and takes the highest:

| Catalog technical impact | Class |
|---|---|
| Execute Unauthorized Code or Commands | `critical` |
| Modify Memory, Gain Privileges or Assume Identity, Bypass Protection Mechanism, Modify Application Data, Modify Files or Directories | `high` |
| Read Memory, Read Application Data, Read Files or Directories | `medium`; `high` if the weakness has an `Integrity`-scoped consequence whose impacts are not all rated `low` |
| Alter Execution Logic, DoS: Crash/Exit/Restart, DoS: Instability, DoS: Amplification, DoS: Resource Consumption (CPU, Memory, Other) | `medium` |
| Hide Activities, Unexpected State, Quality Degradation, Reduce Performance, Reduce Reliability, Reduce Maintainability | `low` |
| Varies by Context, Other, anything else | no contribution |

A CWE with no mapped impact, no consequences or no catalog entry, and no override, leaves
`impact_class` missing and technical severity `null`. It is never rated low. With
`scoring.assume_real = true` a replacement class is used first; see
[below](#rating-a-finding-as-if-it-is-real).

Overrides list exceptions only. Each entry needs a class and a reason:

```toml
[jobs.job_inference_security_review.settings.scoring.cwe_impact_overrides]
"CWE-79" = { impact_class = "medium", reason = "script runs in the victim's browser, not on the reviewed target; ..." }
```

The shipped overrides are CWE-79, CWE-190 and CWE-476 (`medium`), CWE-209 and CWE-601 (`low`), and
CWE-502 (`critical`). Each records a judgement the catalog's worst-case consequence does not
express for the reviewed target. Before adding one, check the score package. An override's factor
detail records `derived_class` whenever the catalog derives a class, so an override that matches
derivation is redundant and can be removed. The old `cwe_impact_classes` key is rejected at load.

**Catalog state.** Derivation needs the run's pinned `mitre` feed with a `mitre-index/2` index
(re-run `mitre_sync` after upgrading; a `/1` index has no consequences).

- **Unpinned, mismatched or unreadable catalog, or a `/1` index.** Nothing is derived. Every
  non-overridden `impact_class` is missing with the catalog gap as its reason.
- **Stale catalog** (older than `feed_max_age_days`). Classes are still derived, as CWE names
  still are. Each factor records `catalog_status = stale` and the stale gap, and the score
  package gains an assumption naming the stale snapshot. Claim CWE validation still falls back
  and records its gap, as before.

`scores.json` records the rule and the catalog identity it used under `impact_class`.

**What a scoring change invalidates.** The model, the impact derivation rule, the overrides and
the pinned MITRE catalog snapshot enter the provider configuration hash. A change to any of them
gives new `score_id`s and invalidates score-dependent PoC eligibility and report projection. It
does not rerun claim discovery or verification. `application_risk_matrix/1` ignores the overrides
and the catalog. It rates its frozen pre-decision-11 CWE table, so a rollback reproduces earlier
ratings.

## Tuning lane B ranking

T-146 adds exact-site operation units alongside retained whole-file fallback units. Each located lead is assigned at
most once to an operation or fallback. New manifests retain source identities even below the hunt cutoff; reviewing
one operation does not count as whole-file coverage. `packages.max_operation_records = "all"` takes every record;
records beyond an integer are counted in a gap. Optional generated DFD/threat-model context is read through the
admitted input contract, bounded by `packages.max_behavior_artifact_bytes`, and joined by original graph identity. The
limit is `"all"`, or an integer for the total size of `result.json`, `dfd.json`, `threat-model.json` and
`evidence.json`. Above an integer no package gets generated-model context: the package manifest and the hunt lane's
package result then list the gap `behavior_model:run: truncated` with the measured size and the limit. Its
boundary/flow questions remain routing context, not predicate evidence or new tool authority.

Lane B ranks review units by the sum of their known signal points (see the design section "Lane B:
open discovery"). All of them are hunted in that order unless `lanes.hunt_max_units` is an integer. Every weight is
set in one table, and the checked-in values are the shipped defaults:

```toml
[jobs.job_inference_security_review.settings.ranking]
lps = 1000                           # full review-prioritization (LPS) score
sii = 1000                           # full source-history instability (SII) score
hotspot = 1000                       # full hotspot score
tag_density = 1000                   # retained key: distinct evidenced security-operation sites
tag_density_full_tags_per_file = 4    # retained key: sites for full points, no file-count multiplier
lead_hint_high = 250                 # per critical or high lead hint (effective severity)
lead_hint_medium = 100               # per medium lead hint
lead_hint_low = 30                   # per low lead hint
lead_hint_info = 10                  # per info lead hint
lead_hints_max = 1000                # cap on the summed lead hints
advisory_kev = 250                   # any advisory in the unit is CISA KEV-listed
advisory_epss = 250                  # times the unit's highest EPSS percentile
```

Every weight is an integer in `[0, 1000]`, except `tag_density_full_tags_per_file`, which is
`[1, 1000]`. Unknown keys are rejected, and an omitted key keeps its default. A weight of `0`
removes that signal's points from the score. The signal still counts as known for the tie-break
and stays in each unit's rank basis. Equal scores and known-signal counts are ordered by the unit's
lead count, distinct scanners, first path and operation line before the unit key. An unknown
signal (a missing producer or feed) still contributes nothing, whatever its weight.

The weights are semantic, not capacity: they are recorded in the package manifest's `settings`
and change the settings fingerprint. Changing them reorders units and moves the hunt cutoff,
which reassembles hunt packages. `review-unit-rank/6` adds `model_check`: 250 points for a unit
with a line the threat model names as an authentication or key step. `/5` weighs high leads and breaks ties by the
unit's own weight; `/4` replaced raw tag counting: language, gap,
reported and derived tags do not add operation points; multiple labels/producers at one physical
site count once. Missing or partial evidence remains unknown rather than proving absence.
Fresh packages use `assemble-review-packages/20` and the model-facing `package-view/11` (`/12` for a lead's view with callers).
Preceding publications remain readable without being reused as the new semantic output.
Generated-map bytes remain bound through final certification. Role counts, verifier independence,
judge policy and execution authority are unchanged; see the
[design and focused unit record](../tasks/2026-11-13-behavior-oriented-review.md).

## Code-graph evidence

When the run has accepted `graph` shards (`job_code_graph_index`):

- **Packages.** Lead packages embed the `dataflow_path` facts correlated `bridged` or `partial`
  with a CodeQL lead, with their sink, entry point, guards and ranges; hunt packages embed the
  unit's sink and entry-point facts. `retrieval.graph_families` lists the accepted families and
  `retrieval.graph_scopes` the CodeQL scope ids they belong to.
- **Hunt unit context (T-5000).** A hunted unit's material that every partition shares (its bounded
  `context` entries, including the graph facts above, its neighborhood and campaign rows, its scanner
  leads, its source identities and the unit-wide retrieval grant) is written once per unit to `assembly/unit-context/<sha256>.json`
  (`package-unit-context/2`) and listed in the package manifest under `unit_contexts`. Each hunt
  package body holds only its own partition and a `unit_context` reference (`path`, `sha256`,
  `size_bytes`, `counts` of entries, files and entities), so `packages.max_package_bytes` bounds the
  partition body alone. The source decides the package count: a unit has one package per share of it
  (`packages.max_view_source_lines`), and leads that do not fit beside that source are listed in the
  view's `omitted_rows.jsonl`. A package of one lead that stays
  above it after every cut is published at its size: it carries a `package_size` gap, the lane step
  counts it in `packages_above_max_bytes`, and an `INFERENCE_REVIEW_PACKAGE_ABOVE_MAX_BYTES` event
  names its largest part. A lead package that is cut gets such a
  document of its own, written before anything is shortened: all context entries (tags with their names), all
  evidence gaps and every granted identity. The worker's view shows the
  reference and the counts and reaches the entries with `expand` on `unit_context.jsonl`, which lists
  the entries of other files in groups that `expand` opens; the
  grant and the citable identities are those of the resolved package, so `find`, `search` and
  citations behave as before. Smoke-cpp run `2026-11-14-0003` is the measured case: one 1,077-lead
  unit at partition size 25 produced 505 near-cap packages of 1 to 3 leads because each body
  carried about 59 KB of identical unit context; with the reference it produced 44. DDNet run
  `2026-12-26-0002` is the case for one package per share: a unit whose campaign rows left room for a
  single lead made 215 packages with the same 9,446 lines.
- **Strategies.** A hunt unit with an accepted `sink_site` family launches `sink_up`; one with an
  `entry_point` family launches `entry_down`. Without them the slot falls back to `persona_sweep`
  with a `required_source_unavailable` gap.
- **Capabilities.** `query_code_graph` is granted to the red, hunter, blue and verifier roles. A
  cell receives and may cite graph rows of its package's `graph_scopes` and nothing from another
  scope. `depth` is capped by `[jobs.job_code_graph_index.settings.graph].max_call_depth` as frozen
  into the run.
- **Evidence admission.** A citation counts toward an obligation only when `predicate-admission/2`
  makes its `(entity kind, predicate)` cell `direct`. Source text cited for anything but the
  construct itself is `analyst_assessed`: recorded in the ledger, listed on the finding package as
  `analyst_assessed_evidence` and in the report, never counted. A tool observation counts only for
  the predicates `tool-rule-predicates/2` gives its producer, rule and result kind (a CodeQL point
  result is `affected_construct` only). Both versions, and `obligation-rules/2` (required predicates
  by claim family), are in the package reuse basis, so changing any of them reruns the affected cells.
- **Evidence and scoring.** A cited graph fact counts as direct evidence only for its mapped
  predicate and only when the re-resolved fact is `direct_eligible`. A dominating guard or a bounded
  range only qualifies `missing_or_ineffective_guard` unless the exported facts show it bounds the
  destination (`evidence-admissibility/3`; the relation then records the reason). Scoring then reads
  `taint_path = graph_dataflow_path`, `attacker_control` from the cited source class, and
  `guard_absent = graph_fact`.
- **Gaps.** Every non-complete graph `(scope, family)` row is a `code_graph` producer gap in the
  evidence map, the packages and the completeness ledger; a run without a `graph` index records a
  `code_graph` `missing` gap.

`tests/integration/test_code_graph_end_to_end.py` exercises this path offline with an injected
worker. No live model or live CodeQL export has run it.

## Review protocol v2 observability

The model-facing layer ([`review-protocol-v2.md`](../architecture/review-protocol-v2.md)) leaves these traces:

- **Denials.** A denied retrieval request is not a gap. It appears as a `REVIEW_CELL_AUTHORITY_DENIED` security event
  and in the cell receipt (`turns[].retrievals[]` with `status: denied` and its code); `counts.denials` and
  `counts.queries` include it. A cell that repeats an identical denial ends `invalid` with one `authority_error` gap
  `repeated_denial:<code>:<tool> <request>`.
- **Label feedback.** The cell receipt records `feedback` (labels dropped, stances recorded as unresolved, leads the
  answer did not account for and whether the cell asked about them again, shapes the expansion repaired),
  `compact_result` (what the model wrote, with a follow-up about left-out leads merged in, kept also when
  the answer was rejected so the rejection can be diagnosed after the run), `result` (the expanded document the
  validators saw), `repair_errors` (why the last attempt was rejected) and `label_table.retrieved` (the `Q` labels). Old receipts are not reused: the executor version
  and validator versions changed.
- **Briefs.** Each lane writes `poc-basis.json` beside `chain-seeds.json` and names it under
  `poc_basis`. Compact discovery can carry bounded `chain_seeds`; the pre-seal composer consumes
  eligible adjudicated claim-ID hints, never seed prose as continuity proof.
- **View bounds.** `max_view_bytes`, `max_view_source_lines`, `max_view_type_declarations`, `max_view_setup_bytes` and
  `max_view_setup_lines` under `[jobs.job_inference_security_review.settings.packages]` bound what a cell sees. A view that omitted rows names
  them in a material gap and in `omitted`; the whole stored package, including every gap, stays hash-pinned.
  A hunt view carries its unit context as a reference plus counts (see "Hunt unit context" above), never inline.
- **Callers in a lead's view.** Off by default. `max_view_caller_bytes` above 0 adds the source around the nearest calls of
  the lead's function, at most `max_view_callers` of them with at most `max_view_caller_lines` lines each
  ([rules](../architecture/review-package-contract.md#callers-in-the-view)). Switching it on or changing its limits gives
  every lead a new cell identity, so its stored answers are not reused: change it between runs. The verifiers of a lead
  claim get the same view and so see the callers too. To compare first, build the views of stored packages both ways,
  without a model call and without writing into the run:

  ```bash
  python scripts/compare-view-callers.py --runs-dir runs --run-id RUN_ID \
    --package PACKAGE.json --out NEW_FOLDER --caller-bytes 12288
  ```

  `--package` may be repeated or name a folder. The output has `<id>.without.json` and `<id>.with.json` for each package,
  and `summary.json` with the added bytes, a token estimate and the sections that changed.
- **Memo reuse.** `INFERENCE_REVIEW_CELL_COMPLETED` carries `reused` (bool), `reuse_source` (`receipt` on resume,
  `memo` on a blue result memo hit, otherwise null) and `memo` (`hit`, `miss`, `unavailable`, or null when the cell
  is not memo-eligible). Lane documents count `cells_memo_reused` and `memo_cache_unavailable` beside `cells_run`
  and `cells_reused`.
- **Findings so far.** `INFERENCE_REVIEW_PACKAGE_SETTLED` is written once per package when its discovery and all its
  claims have ended: `packages_done`, `packages_total`, the lane's running number of `findings` in state `supported`
  or `confirmed`, and the package's `new_findings`. Which of them make a pair is known only after the lookup of the
  links: `INFERENCE_REVIEW_ATTACK_CHAIN_COMPOSITION_COMPLETED` gives the `findings` that entered the chain stage and
  their `pairs`. The run monitor shows both.

## The adjudication judge

After a team's red, blue and blind-verifier cells finish, an `adjudication_judge` cell may judge each claim
([`review-judge-and-poc.md`](../architecture/review-judge-and-poc.md)). The judge sees the labelled package, the claim
and two sides, A and B, in an order fixed by `sha256(manifest || claim || "judge-order")` and unrelated to role. It
answers `A`, `B`, `both`, `neither` or `unresolved` with citations; the application de-shuffles the answer to
`red_correct`, `blue_correct`, `partly`, `neither` or `unresolved` and records it. **It never sets a claim state:** R5
and R6 are unchanged, confirmation still needs the blind verifier, and the judge's relations (provenance
`adjudication_judge`) are published but not counted by R5 or scoring.

```toml
[jobs.job_inference_security_review.settings.roles.adjudication_judge]
enabled = true                      # false removes the judge cells and the verdicts
when = "all"                        # "all": every claim red affirmed; "disagreement": only where blue differs; "conflict": see below
judges_per_claim = 1                # 1..5; each judge sees the sides in its own deterministic order
workers = 4
model_profile = "default"           # a different profile gives a different judge model
require_distinct_from_roles = ["hypothesis_hunter", "red_team_analyst", "blue_team_refuter"]
max_why_chars = 600                 # a side's reason as shown to the judge
max_cited_rows_per_side = 12
max_cited_row_chars = 400
```

- **Cost.** `when = "all"` adds one judge cell (up to `max_turns` turns) per admitted claim that red affirmed, per
  `judges_per_claim`. `when = "disagreement"` runs a judge only where a blue cell contradicts, qualifies, leaves a
  predicate unresolved or gave no answer, or the two blue cells disagree. `when = "conflict"` is narrower: a
  judge runs only where a blue cell contradicts or qualifies, or two blue cells give different resolved
  answers. An unresolved or missing blue answer alone does not call one. Intentionally unselected
  judges permit `not_convened` PoC candidates when all other gates pass; failed or incomplete
  selected judging does not.
- **Model.** `judge_model_distinct` records whether the judge's model profile differs from the roles in
  `require_distinct_from_roles` on the claim. It is recorded in the verdict, the finding package
  (`independence.judge_model_distinct`) and the handoff accounting (`accounting.judge_verdicts`), and is never required.
  The dev judge uses `default`, while its verifier uses `verifier`; production role overrides
  select `strong`. See the model identity qualifications above.
- **What changes.** Adding or changing this block changes the configuration hash and the judge cells' fingerprints.
  The job runs again as a whole.
- **Where it shows.** The ledger has one `judge_verdict` event per judge cell; a finding package carries
  `judge_verdict` (`disagrees_with_state` is set when the judge sided against a `confirmed` or `supported` finding);
  the gate and the report show it read-only; the handoff's `accounting.judge_verdicts` counts verdicts by outcome. A
  judge cell that failed is an ordinary cell gap, and a verdict whose request could have carried a red or blue
  identifier is dropped with an `authority_error` gap.
- **Role-blind request.** The judge's request never holds a role, task, persona, actor, cell or (when the judge runs on
  another model) model name of the red or blue side. `judge-request-check-<attempt>.json` beside the cell receipt
  records the check (hashes only).

### PoC candidates

The handoff's `poc_candidates` lists claims that are `supported` or `confirmed`, carry a
`poc_basis` with a resolved entry point and call path, and have a configured
`application_risk_matrix/3` technical severity. Judging must either be complete with an admitted
`red_correct` verdict (or `partly`, unless switched off below), or have no selected judge cells at all
(`not_convened`). A null verdict alone is not evidence that judging was intentionally omitted:
failed, timed-out, invalid, untrusted, not-launched or partially completed selected judges block
candidacy. Missing severity or PoC basis also blocks candidacy; no score is inferred from lead priority.

```toml
[jobs.job_inference_security_review.settings.poc_candidates]
accept_partly = true                         # false refuses a judge verdict of "partly"
risk_ratings = ["low", "medium", "high", "critical"]
```

An entry holds the claim and package ids, state, judge verdict, the `poc_basis` (hash and bounded copy), the finding
package reference and the evidence relation ids. A later job reads the list; this one never builds or runs a proof of
concept.

## Ship-block status

Every finding package records a `ship_block` decision under `ship-block-policy/1` (decision 1),
computed in `review/ship_block.py` when the handoff is published. The first matching row wins:

| Status | When |
|---|---|
| `ship_blocking` | The claim is `confirmed`, it qualifies, and distinct verification held. |
| `ship_blocking_pending_distinct_verification` | The claim is `confirmed` and qualifies, but its verifier ran on a red cell's model. |
| `needs_verification` | The claim is `supported` (not independently confirmed) and would otherwise qualify. |
| `decision_pending` | The claim is `confirmed` or `supported`, does not qualify, and a material input is missing: its technical severity is unrated, or the score package lists material missing factors. Not a release decision. |
| `not_ship_blocking` | Anything else: a rated claim below the blocking thresholds, or a state that cannot block. |

Precedence is the table order. The three qualifying statuses come first because they name the next
action (block, get a distinct verifier, get independent confirmation), and a KEV-listed dependency
qualifies even when its severity is unrated. `decision_pending` is returned only when the claim does
not qualify and the missing input could still change that. It is never published as "does not
block". Its reasons are `technical_severity_unrated` and one `missing_factor_<name>` per factor
that keeps the severity unrated; resolve them as described under "Tuning scoring".

A claim qualifies when `application_risk_matrix/3` rates its technical severity in
`blocking_technical_severities`, or when it is a dependency finding with a KEV-listed reference
input. A dependency finding is a claim proposed from a lane A lead of a `dependency_lead_families`
family. CVSS and SSVC outputs, and the NVD reference CVSS vectors, are recorded under
`ship_block.displayed_context` with `decides = false` and never change the status. A claim without
an `application_risk_matrix/3` rating (for example a missing `impact_class`, or missing factors that
leave the severity interval open) records the reason `technical_severity_unrated` and is
`decision_pending` unless the KEV dependency path applies. Treat that as a gap to resolve, not as a
low-risk verdict.

```toml
[jobs.job_inference_security_review.settings.ship_block]
blocking_technical_severities = ["high", "critical"]   # bands of application_risk_matrix/3
kev_dependency_blocks = true
dependency_lead_families = ["dependency_advisory", "artifact_scanner"]
```

Each package's `ship_block` record holds the status, the policy version and `policy_sha256`, every
condition evaluated, the inputs (claim state, technical severity and its score id, lead families,
KEV flag and verifier distinctness), and citations to the adjudication, the deciding score package
and the verification review. The handoff's `ship_block` object counts findings per status, overall
and per lane.

## Remediation intake and verification backlog

Decision 4 separates the findings the handoff publishes:

- `remediation_intake` lists only `confirmed` finding packages, with their ship-block status.
  It is the only finding list `job_remediation_planning` reads (the handoff's `planned_consumers`
  also give that job `score_packages` and `gap_ids`).
- `verification_backlog` lists `supported` finding packages labelled `unconfirmed`, with the
  required predicates that still lack direct support (`missing_predicates`) and their gap ids.
  No remediation job reads it. A backlog item enters remediation only after a later review
  confirms it.

The historical `planned_consumers` projection does not grant reads. Planning, validation, the
gate and report are implemented with typed input contracts. Planning/validation read the
accepted review and exact prerequisite bindings; the final report reads only the gate-certified
snapshot, not the review handoff independently. See [remediation](remediation.md),
[final publication](final-report.md) and [input admission](../architecture/job-input-contracts.md#admission-and-read-receipts).

## Outcomes

- Failures of a model call, such as invalid output or a refusal, become typed gaps. The handoff is then published with status `DEGRADED`.
  `review_incomplete = true` is set when the gap ratio of the whole review, or of any
  one lane, exceeds `lanes.incomplete_gap_ratio`.
  This continuation applies only while the runtime permits it: an active first-error controller
  can raise `ReviewStopped` instead. Cancellation/admission refusal is not successful coverage.
- If the provider is down, the job waits for it and then stops. If it works, open questions are asked once more. When at
  least four packages and more than `lanes.incomplete_gap_ratio` of a step's questions stay open, the job stops; otherwise
  each package gets a gap ([recovery runbook](recovery-repair.md#when-the-model-provider-gives-no-answer)).
- A failure of the machine or of our own code is never a gap, even when it hits only one package. It faults the
  whole step. A faulted step is retried once. A second fault fails the job,
  no handoff is published, and no job that needs the results starts. Fix the cause and restart the same run
  ([recovery runbook](recovery-repair.md#a-step-that-fails-twice)).
- Integrity failures block publication and leave the accepted pointer unchanged. These include a
  tampered manifest or shard, a broken ledger chain, a non-deterministic merge, or the application
  granting a forbidden capability.
- Within one attempt a succeeded cell whose fingerprint still matches is reused. A new attempt runs
  every cell again. With answer reuse switched on it can take the recorded answer of its own run for
  an identical request ([recovery runbook](recovery-repair.md)).
- Within a run, a later round's blue cell for the same claim and round-free request reuses the earlier blue
  result through the [blue result memo](#blue-result-memo). An unavailable memo store only costs model calls; it is
  never a gap or a failure.
- A selected judge that fails, times out, returns an invalid answer, fails its blindness check or cannot launch
  under the budget remains a terminal cell with a named gap. R5 still adjudicates the claim; publication retains
  any admitted verdicts and the judge gap ids. The claim is never a PoC candidate, even if another judge succeeded.
  A null verdict alone does not mean `not_convened`: that fallback requires no selected judge cells. The accepted
  reader rechecks this distinction against the ledger. `accounting.judge_verdicts` counts only admitted verdicts,
  while `lanes[].cells_by_status` includes every judge cell.
- An explicitly disabled model profile dispatches no team, triage or planner model calls. Team cells are
  `not_launched` with `model_profile_disabled` coverage gaps; a disabled judge profile is intentionally not
  selected and is recorded as such. Triage retains deterministic assessments and verified cached results; remaining
  unknown leads carry `triage_failed:model_profile_disabled`. Hunting falls back to deterministic rank selection
  with `hunt_plan_unavailable:model_profile_disabled`. An enabled profile with `max_queries = 0` is different:
  it may still make its bounded final-only model call, but cannot retrieve.
