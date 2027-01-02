---
title: "Lead severity triage"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_inference_security_review"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Lead severity triage

`job_inference_security_review` runs `triage.lead_severity` after accepting the review scope and
before assembling lead packages. It gives every lead that has a deterministic basis an *assessed*
severity beside the scanner's *reported* one, and sends only leads reported `unknown` that no
deterministic step decided to the model. The same task then gives every lead in scope a
[first check](#first-check-of-every-lead), which rates it before a review package is built. A scanner rating that exists is never rewritten: a scanner's
`medium` on a format-string sink encodes the rule's confidence, the assessed `high` the impact of the
weakness class, and lane admission weighs both (`lanes.lead_admission_basis`, below).

The stage chooses an assessed severity in this order:

1. `lead-severity-rules/1`, the typed rules in
   `jobs.job_inference_security_review.settings.triage.rules` (every lead); a row's `rule` is an exact
   id, `*` for every rule of the scanner, or a case-insensitive glob such as `*cpp-banned-function-high`
   when the engine prefixes the rule file path;
2. `cwe-impact-derivation/1` over the run-pinned MITRE CWE catalog (every lead with a rule CWE; a
   catalog impact class of `critical` or `high` ranks the lead `high`, `medium` ranks it `medium`, a low
   class decides nothing);
3. one bounded `lead_triager` model turn per batch, using the configured `triage` model profile
   (leads reported `unknown` only).

### Where a lead's CWE comes from

The CWE decides more than the assessed severity: it picks the reviewer persona, goes to the first check, and keeps
different defects at one place in different groups. A lead takes its CWEs from the first of these that has any:

1. The scanner: a CWE field, `rule_mapping`, or the SARIF tags of the rule or result. CodeQL uses only the tags
   (`external/cwe/cwe-190`).
2. For SAST and CodeQL leads whose scanner names only a CERT rule (`external/cert/id/mem50-cpp`), the CWEs that the
   rule's SEI CERT page lists under Related Guidelines. They are in
   [`data/reference/taxonomy/cert-cwe.json`](../../data/reference/taxonomy/cert-cwe.json), with the source page of each
   row. The package marks such a CWE with the origin `cert_rule`, because the scanner did not state it.

For SAST and CodeQL leads the dangerous-sink rules then add the CWE of a known sink call.

Most C++ CERT pages list no CWE. The map names those rules in `unmapped`, their leads stay without a CWE, and
`counts.cert_rules_without_cwe` in the package manifest counts them per rule. The file is pinned by its SHA-256 in
[`review/cert_weaknesses.py`](../../src/appsec_review/review/cert_weaknesses.py), not in the configuration, so a new
version of it does not change a frozen run's configuration. Update both together.

The lead also keeps the rule author's own rating of a CERT rule (`external/cert/severity/high`, `medium` or `low`) as
`rule_author_severity_tag`. It rates the rule, not the finding: the reported and assessed severity, admission and
ranking don't read it, and the package doesn't show it. Only the first check reads it, as a reason to ask for a
second opinion before a low rating sets the lead aside.

### Leads without a triage row

A lead with a known reported severity and no table row or rule CWE gets no row: the scanner's value
stands alone (`triage_state: not_needed`).

The checked-in development configuration keeps that profile on Haiku. The model has no tools and
receives only the scanner rule, bounded message and path, pinned reference context, a bounded
source excerpt, and the finding's bounded `tool_facts`. Secret-family excerpts pass through
`secret-redaction/1` first. Invalid output may get one repair turn when retry policy and execution
admission permit it; active first-error mode does not promise a retry. Provider failure, timeout, an
oversized request, insufficient context, or uncited numeric reasoning leaves the lead `unknown`
with a named `triage_failed:*`, `triage_skipped:*`, or `triage_unresolved:*` gap; it never becomes
`low` by default. The excerpt's lines are shown whole, however long they are. A finding whose excerpt doesn't fit into a
request of its own gets no severity (`triage_failed:request_too_large`).

## Numeric reasoning must cite a tool fact

The model step applies `numeric-reasoning-guardrail/1` (`review.numeric_reasoning`). Models often
reach a right answer through unsound reasoning about value ranges, bounds, integer overflow or
wrap, and loop trip counts or termination, so such facts must come from a deterministic tool.

- Each finding of the request carries `tool_facts`. A fact id is a kind letter plus a 1-based
  ordinal, unique within the finding. Today the only fact is `O1`, the scanner observation itself:
  scanner, rule id, bounded message, path and line. The facts are part of the finding input, so
  they feed the cache fingerprint.
- A result item may set `tool_fact` to one supplied fact id. An id the finding did not supply is a
  validation error that goes to the repair turn, like an unknown lead id.
- When the reason uses numeric reasoning (`range_bound`, `arithmetic_wrap` or `loop_iteration`)
  and cites no supplied fact, the lead stays `unknown` with
  `triage_unresolved:uncited_numeric_reasoning`. Fresh and cached items pass the same check.
- An accepted numeric assessment records the cited fact in `assessed.tool_fact`. Every lead row
  whose reason used numeric reasoning carries a `numeric_reasoning` block with the rule, the
  detected categories and the cited fact; an unresolved row also keeps the model's severity and
  reason for audit. The document-level `numeric_reasoning` block records the rule id, the gap code
  and the cited and uncited counts.

The deterministic steps (`lead-severity-rules/1` and the CWE-catalog derivation) are not subject to
this check.

## What the result changes

The assessed value controls lead ordering and admission only. It does not feed scoring, claim state,
or ship-block policy. Lane A admission (`lanes.lead_admission`) weighs the two severities under
`lanes.lead_admission_basis` through
[`review.packages.severity_admission`](../../src/appsec_review/review/packages.py#L569):

- `either` (default): the lead is admitted when its reported **or** its assessed severity is in the
  policy; the `admission_reasons` name the severity that admitted (`reported_severity`,
  `assessed_severity`, or both). An assessment never demotes a reported `high`.
- `reported`: the earlier policy, the *effective* severity (reported when known, else assessed).
- `assessed`: the assessed severity when one exists, else the reported one.

The function's source docstring uses the following documentary policy label. It is not a
registered schema or an identifier emitted in an admission record:

```text
lead-admission-basis/1
```

The package manifest's `admission` entries and `excluded-leads.json` carry `reported_severity` and
`assessed_severity` (with its source) beside every lead and the basis in force, so "reported medium,
assessed high, admitted" reads differently from "reported medium, assessed medium, excluded".

Each lead-menu record keeps both sides:

- `original`: the scanner's native and normalized values;
- `assessed`: value, source, basis, reason, version, and triage identity, or `null`;
- `effective`: the reported value when known, otherwise the assessment, otherwise `unknown` (it orders
  the lane; admission weighs reported and assessed as above);
- `gap`: why an unknown lead remained unresolved.

## First check of every lead

`lead-first-check/1` ([`review/lead_first_check.py`](../../src/appsec_review/review/lead_first_check.py), guidance
role `lead_first_checker`, task `lead_first_check`) runs after the severity assessment. Its model calls are made,
counted and priced under the role `lead_triager`, like the severity turns. It answers two questions about every
in-scope lead: does the report hold, and how bad is it if it does? Leads excluded from the review scope (tests,
style rules, vendored code) are never sent. No count limits the queue; it is worked through in batches, KEV-listed
leads first, then by severity. When [`[vetting] severities`](job-tuning.md#which-issues-are-vetted) holds all five
levels, no rating can set a lead aside, and only the leads that admission would leave out and those that
`check_admitted` names are asked about.

The rating can set aside any lead. The answer whether the report holds decides about the leads that admission leaves
out, and about those of the admitted ones that `check_admitted` names:

| `check_admitted` | Admitted leads whose answer decides, too |
| --- | --- |
| `none` | none |
| `assessed` | those with the single reason `assessed_severity` whose scanner reported a known severity outside `lead_admission`. The assessed severity comes from a rule table or a CWE; nobody has looked at the place |
| `all` (shipped) | every lead that admission takes |

A KEV-listed lead is never one of them. The answer decides about these leads as about the others, so one of them
stays out only after a model answered; without a usable answer it is `unchecked`. Its row keeps in
`would_admit` the reasons for which admission would have taken it. A lead that passes has both reasons on record, for
example `assessed_severity` and `first_check_looks_real`; one that doesn't has none, and the answer as
`residual_coverage`. `excluded-leads.json` shows the state, the model's reason and `would_admit` beside each lead that
the check set aside. Such a lead was checked and not taken further; that is neither a full review nor proof that the
place is safe, and it stays on the hunt menus.

The other sites of a repeated pattern are not asked about. When the check sets all representatives of a group aside,
the sites share their `residual_coverage`, name a representative in `canonical_lead_id`, and the package manifest
records a gap with their number. What the reachability step finds out about a representative, or that it has no score, says nothing about the
other sites. They then have `residual_coverage: repeated_pattern`.

The model sees the scanner's rule, message, CWE reference and position, and the enclosing function or a window around
the line. It does not see any severity that a tool reported or that the triage assessed, nor a CVSS score. A lead without source text, and every dependency advisory, comes with its
scanner's record as well: package, version, advisory text, fixed versions and whether the program uses the package, or
the checked property of a built file. An advisory in a manifest or lock file shows the entries that name the package.

Some leads have a path and a line, but their index record has no location; today these are the failed OWASP controls. Both the
severity triage and the first check then read the file at the recorded path, from the same source snapshot and with the same
checks as every other read. Slashes and case may differ, but another file that only ends like the path is never taken. For a failed control, the
other places that its assessment cites are shown too, those that speak against the control first. They have a line budget of
their own, as large as `max_function_lines` in the first look and `max_context_lines` in the second. What didn't fit is named, and while a
place against the control isn't shown, no answer sets the lead aside. If the file can't be used, a [gap](#configuration-and-recovery)
gives the number of leads per family and reason.

Source lines are shown whole, however long they are. If a lead's evidence doesn't fit into a request of its own, related code is
left out first, then the ends of the longest lines, the lead's own line last, and then the lines farthest from it. A cut line
ends in `...[line cut]`, and the block lists it in `cut_lines`. An answer sets a lead aside only when its request showed all of the lead's own
code: the enclosing function from end to end, without one the whole file, in a manifest the whole section, and for an advisory every
entry of its package. If the braces of a C, C++ or C# function differ between `#if` branches, so that it isn't sure where the
function ends, it doesn't count as shown whole. The first look may show only a window, if the function is longer than `max_function_lines` or the file longer than
`max_excerpt_lines`. If its answer would then set the lead aside ("true but harmless", "does not look real" or a rating below the
setting), a second look shows the code whole, however long it is, and that answer decides. If it doesn't fit into one request, or
the second look gets no answer, the lead goes on: "true but harmless" and "does not look real" count as `undecided`, and the low rating
doesn't keep it out. Looks without an answer count towards the stop for a lost model.

The model answers per lead, with a short reason, the evidence labels it used, a severity and, only if the evidence
leaves it open, a range:

| State of the lead | Meaning | Effect |
| --- | --- | --- |
| `looks_real` | the evidence supports the report, and an effect on security or stability is plausible | admitted to lane A with the reason `first_check_looks_real`; reported and assessed severity stay as they are |
| `rated_below_vetting` | the rating does not reach the vetting setting, whether admission takes the lead or not | `not_admitted`, `residual_coverage: first_check_rated_below_vetting`; no lead package |
| `not_scored` | the lead would get a package and is neither KEV-listed nor about an open password or key, but has no valid rating after all tries, for whatever cause | `not_admitted`, `residual_coverage: first_check_not_scored`; the row keeps its earlier state as `first_check_state` and the cause in its `gap` or `score` |
| `no_route_found` | the lead would get a package, but the reachability analysis found no route to its place in the program. This doesn't rule one out | `not_admitted`, `residual_coverage: first_check_no_route_found`; the row keeps its earlier state as `first_check_state` |
| `missing_fact` | the lead would get a package, but every path to its place lacks a fact that the analysis can name. A lead whose weakness type does harm without any input goes on all the same | `not_admitted`, `residual_coverage: first_check_missing_fact`; the row's `reachability.reasons` has the names of the facts |
| `file_not_built` | the lead would get a package, but every analysed build records its C or C++ file as not compiled. A KEV-listed lead goes on all the same | `not_admitted`, `residual_coverage: first_check_file_not_built` |
| `file_not_parsed` | the lead would get a package, but tree-sitter has no usable output for its file, so nothing confirms its line | `not_admitted`, `residual_coverage: first_check_file_not_parsed` |
| `set_aside_by_model` | the lead would get a package, but a model closed every way in | `not_admitted`, `residual_coverage: first_check_no_input_path` |
| `not_reachable` | only with `[vetting] not_reachable_is_proof = true`: takes the place of `no_route_found` | `not_admitted`, `residual_coverage: first_check_not_reachable` |
| `true_but_harmless` | the report is right, but the model sees nothing that follows from it; the rating reaches the setting | admitted with the reason `first_check_true_but_harmless` |
| `true_but_harmless_not_admitted` | the report is right, nothing follows from it, and the rating is below the setting; or `admit_true_but_harmless = false` while all levels are vetted | `not_admitted`, `residual_coverage: first_check_true_but_harmless` |
| `does_not_look_real` | the evidence shown speaks against it; for a serious report two conversations say so | `not_admitted`, `residual_coverage: first_check_does_not_look_real` |
| `does_not_look_real_admitted` | the same, with `admit_not_real = true` | admitted with the reason `first_check_does_not_look_real` |
| `undecided` | still "needs more context" after the last look | admitted with the reason `first_check_undecided`, and a gap; while `[vetting] severities` leaves a level out, [`third_look_undecided`](#the-third-look) decides |
| `no_source` | the lead points at no source text, and its record does not settle it | admitted with the reason `first_check_no_source`, and a gap |
| `undecided_not_admitted` | undecided although the lead's own function was shown whole, with `admit_undecided = false` | `not_admitted`, `residual_coverage: first_check_undecided`, and a gap |
| `unchecked` | no usable answer, no second answer where "does not look real" needs one, or the source could not be read | admitted with the reason `first_check_unchecked`, and a gap that names the cause |
| `admitted_rated` | admission takes the lead, and the rating reaches the setting or the lead has another reason than its severity | stays admitted |
| `admitted_unrated` | admission takes the lead, and there is no usable rating | stays admitted |
| `admitted_without_check` | admission takes the lead, all levels are vetted, and `check_admitted` does not name it | not sent |

While `[vetting] severities` leaves a level out, only leads with a valid rating get a package. So `undecided`, `no_source`,
`unchecked` and `admitted_unrated` are then what the first check itself says of a lead, and one without a rating ends as
`not_scored`. That includes the exploration reserve. Only three kinds get a package without a rating: a KEV-listed lead,
because it is never rated below high, one about a password or key that lies open, and one that stays undecided after the
third look, with `third_look_undecided = "review"`.

**Held leads.** `not_scored` means that nobody could say how bad the lead is. It waits with its tool's severity on record.
A restart asks again only if there was no usable answer, for example after an outage. "Needs more context" is an
answer: every look is stored, and a restart with the same evidence, instructions and model takes it over without a new question. What
happens to a lead that stays undecided after the [third look](#the-third-look) is a setting, and the gaps give the numbers. `no_route_found`, `missing_fact`, `file_not_built` and `file_not_parsed` are not verdicts. The lead keeps
its score, is listed in the reports, and waits: it gets no package, and no model is asked about the missing fact or the file.
[`[vetting] not_reachable_is_proof`](job-tuning.md#which-issues-are-vetted) switches the first two, and
`allow_files_not_built` the third.
[Held issues](../architecture/filtered-issue-stream.md#held-issues) says which leads are held and which go on.

Before any of this is asked, the job checks that every program store and tree-sitter's output are there. If not, it
[stops](../architecture/filtered-issue-stream.md#when-reachability-cant-be-decided) before its first model call.

**The rating decides about packages, not about truth.** A lead set aside keeps its row with score, location, reason
and cited lines. It is not called false, and the hunt still covers its code. These rules hold for a rating that would
set a lead aside (`review/issue_scores.py`, shared with the
[score of the candidate issues](../architecture/inference-security-review.md#score-before-vetting)):

- It names source lines that were shown. Otherwise the lead is asked about once more and then counts as unrated.
- When a tool reported the lead as critical or high, or its CWE usually has that impact, or its rule has the tag
  `external/cert/severity/high`, or the rating itself says critical or high, [another model](#the-second-opinion) is asked
  in a second conversation that doesn't mention the first one. The last case only exists where `[vetting] severities` leaves out
  high: then each lead rated high takes a second question, and the estimate counts one for every lead. The higher rating counts, and it is enough when one of the two names lines. Without a second answer the lead
  is unrated. The CWE's impact is the worst one of all the lead's CWEs. The CERT tag rates the rule in general, so it
  is not used as the lead's reported severity and not shown to the model.
- A usually critical CWE asks for the second opinion and does nothing more: two low ratings set the lead aside. (A claim
  of the hunt or of a lead package goes on in that case.) `critical_types_set_aside` counts such leads per CWE and state.
- A KEV-listed lead is never rated below high.
- A known library vulnerability is rated by its published CVSS score, without a model. Without a usable score it is
  unrated. The two rules on cited lines and on a second answer don't apply to it.
- A lead that is admitted because it is KEV-listed (`kev_listed`) or through the exploration reserve
  (`exploration_reserve`) is rated for the record and keeps its admission, whatever the rating is. A lead of the reserve
  needs one, though; a KEV-listed lead doesn't.

An admitted lead that `check_admitted` doesn't name never loses its package because the model doubts the report; only the
rating and the reachability step can do that.

#### The second opinion

A lead is set aside as "does not look real" only when two different models say so. This holds for every lead that
admission leaves out or that `check_admitted` names, whatever its severity, CWE or CERT tag is. The model of
`second_opinion_profile` is asked in a second conversation, which doesn't mention the first one. The row's `not_real`
holds the outcome and the other answer:

- `confirmed`: both say so, and the lead stays out, whatever its rating is.
- `disputed`: the second answer is another one. The lead goes on with that answer, and the higher of the two ratings
  decides, as for a lead that nobody called unreal. `admit_undecided = false` doesn't keep it out.
- `missing`: there is no second answer. The lead is `unchecked` and has no rating, so it isn't set aside.

An answer of the model that gave the first answer is not a second opinion. This can happen when the other model refuses
and the first one stands in for it. The answer is dropped, the outcome is `missing`, and the row says which model answered
twice. When the model of `second_opinion_profile` already gave the first answer as a stand-in, the model of
`model_profile` is asked instead. The same rules hold for the second opinion on a low rating.

Without `second_opinion_profile`, `outage_fallback_model` gives the second opinion, or the first model again if there is
none. Then two answers of one model can set a lead aside. All profiles in the repository name another model.

With all levels vetted, or with `admit_not_real = true`, one answer is enough, because it doesn't keep the lead out.

#### What is asked and shown

Leads with the same rule and message on the same line, as two scanners with one rule set report them, are asked about
once. Each has its own row, and `same_as` names the lead that was asked. `answered_by` names the model that gave the
answer. `counts.answered_by_another_model` counts the leads whose first question went to the outage model; second
opinions are not part of it.

A lead answered `needs_more_context` gets one second look, unless the accepted indexes hold no further source for it. So does
a lead that would be set aside without all of its own code shown.
The application supplies the material, because a lead without a review package has no retrieval capability: the whole
enclosing function or file, and called functions, call sites and types up to `max_context_lines`. The request names what exists
and is not shown.

Both looks at a C, C++, C# or Java lead show the functions that prepare the values at the lead's line
([`review/setup_functions.py`](../../src/appsec_review/review/setup_functions.py)): a length getter, an allocator, a lookup that
can return null, the other functions that set a member. What gives a value used at the line comes first, a call that has
nothing to do with the line isn't shown. `called_before` in the request says for each of them on which line it is called, why it
is there and how sure the link is. When several definitions fit, none is shown, and the request names the candidates. The first
look has `max_setup_bytes` for this, with `max_setup_lines` per function, and the second one `max_context_setup_bytes`; 0 turns it off. What didn't
fit or wasn't found is in `not_shown`. The estimate printed before the check counts the first looks and second opinions, not the second and third looks.

#### The third look

A lead that is still `needs_more_context` gets a third look ([`review/lead_third_look.py`](../../src/appsec_review/review/lead_third_look.py)).
So does a lead that one answer would set aside while its second opinion says `needs_more_context`.
Here the model says which fact is missing and asks for source itself: up to `third_look_reads` lookups per round, by place
or by name, as `read_source` offers them to the review teams. A name gives its definitions and the lines that use it, so it also finds
callers. The next request shows the results, up to `third_look_bytes` per round. After `third_look_rounds` requests it has to answer.
One request holds `third_look_batch_size` leads, and the model is `models.third_look`. Refusals, retries, the outage model
and second opinions work as in the first look. In the telemetry the calls have their own row, `lead_third_look`.

A lead that is undecided even then, by this look or by the second opinion on its low rating, isn't dropped. Its row has the
missing fact in `missing`, and
`third_look_undecided` decides what happens to it:

- `"review"` (the default): it goes to the full review if its scanner's own severity is vetted or unknown. `undecided_review` is
  true in its row.
- `"hold"`: it is held as `not_scored`.

A lead with a lower severity is held either way. The gaps of the job give both numbers, and the document has them as
`counts.undecided_to_review` and `counts.undecided_held`. Leads that are known to be exploited or about an open password or key go on as
before. With `[vetting] reachable_only`, an undecided lead that goes on is still checked for a route from untrusted input.

A call that failed or was refused is never "undecided", and an answer that only declines the work counts as refused. It is asked again or goes to the other model. After that the lead is
`unchecked` with the cause, and a restart asks about it again. `third_look = false` turns this look off. Then a lead that two
looks left open is held without a rating.

A failed batch is split down to single leads, and a missing, repeated, invalid or uncited item is asked again. Only
then is the lead `unchecked`; it is never recorded as `does_not_look_real`. A rate limit is waited out and is not a
failure of the batch. A failed connection is waited out in the same way while no other request is answered.

The check stops asking when the provider answers nothing any more: after 30 failures in a row, or when a request has
waited its full time while no other request was answered. A rate limit that never clears ends the check in the same
way. The remaining leads then go to `outage_fallback_model`, if one is set. Answers already given stay, and the second looks go to that model too. The block `model_switch` records
from which model, to which, when and why. The switch also happens when more than half of a stage's leads could not be
reached without such a stop. A rerun asks the configured model first again and reuses the stored answers of both.

When no model is left and 50 or more leads have no answer, the job fails with `LeadCheckOutageError` instead of
leaving them all without a rating, before a review package exists. It doesn't matter whether the model went away at
the start or after thousands of answers. The job also fails when 50 or more leads, and more than half of those to
check, could not be reached without such a stop. A rerun continues from the stored answers and asks only the open ones.

Rate limits that pass, content refusals and single failures never switch the model and never fail the job: the leads
that still have no answer are `unchecked` and, unless every severity is vetted, held as `not_scored`. So are fewer than 50
leads that a lasting outage or rate limit left open. The gap `first_check_failed:<cause>` gives their number.

### When too many answers can't be used

A held lead without a rating was judged by nobody. A few of them are the normal remainder. When more than
`max_unusable_share` of the asked leads, and at least 10, have no usable answer after all tries, the job fails with
`UnusableAnswersError` before a review package exists. The message gives the number, the share and the causes. Refused,
invalid, missing and incomplete answers count, and so do single timeouts. "Undecided" is an answer and doesn't count.
Neither do causes that another answer wouldn't change: a library vulnerability without a CVSS score, source that can't be
read or shown (`source_unreadable`, `no_source_line`), a spent budget, and leads that an outage left open. The limit applies
while severity filters. When all five severities are vetted, such leads go to the full review anyway.

The same limit holds for the claims of the hunt, the lead packages and the club, which `review/pre_vetting.py` rates
([score before vetting](../architecture/inference-security-review.md#score-before-vetting)). Their number isn't known
beforehand. So the job looks after each package, and the share is of all claims that this process has rated so far in the
attempt. The hunt and the lead packages are rated in processes of their own, so `merge.claims` looks once more at the
claims of both together, before anything else is paid for. One package that no model can answer about doesn't stop the
job, however many claims it has: at least three packages must have claims without a usable answer, and there must be more
of them than the share without the package that has the most, too. `merge.claims` also stops a review that has only one or
two packages in all. The claims without an answer are held as `not_scored` either way. The message then says "scoring
stopped" and names the claims.

`job_independent_review_club` rates its claims itself and has a count of its own, and so has the review when it rates the
ones that the club left open. Both look once more when the last area is rated, so a club with one or two areas stops too.

Fewer than 10 claims are too few for the share. But a finished job is never asked again, so the last look also stops when
not one claim of the hunt, about the leads, or of the club has a rating. Each of these three groups counts for itself:

- **Another try can help.** At least one claim failed for something that isn't on the list below: a timeout, a provider error,
  an invalid or empty answer, or a cause that the job doesn't know. The job stops with `UnusableAnswersError`. A switched-off
  model profile counts here too, although it needs a change first. The message gives the number per cause, and a restart asks
  only about the open claims again. It also names each model that didn't answer with what the call said, for example
  `no answer from gpt-x (model_not_found)`. A model that doesn't exist can never answer, so change that setting first:
  `models.first_check`, `first_check.outage_fallback_model` or `inference.refusal_fallback_models`.
- **A restart with the same settings would end the same way for every claim.** So the job goes on and records
  the gap `claim_scoring_unrated: none of the claims about leads (3) has a rating: refused: 3`, or
  `club_claim_scoring_unrated` for the club. The final report names it under `claims_not_scored`. The causes:
  - `refused`: every configured model refused the claim.
  - `request_too_large`: the claim alone, without any source, is over the input limit of every configured model that
    didn't refuse it.
  - `output_limit_every_try`: each of the at least two tries with the claim alone went over the model's output limit. A
    model that refused isn't counted as a try. In a run in
    [first-error mode](../architecture/review-inference-and-guidance.md) one try is enough. `model_token_limit` means that
    another try ended differently, and stops the job.

  If one model refuses or is over a limit, the other one is asked. When that one fails in a way that can be repaired, its
  cause counts, and the job stops.
- With `max_unusable_share = 1.0` the job goes on in the first case too, with the same gap.

Claims that a model left undecided or rated without a valid source line, and those that the budget didn't reach, are no
reason to stop here.

A group that has ratings for some of its claims never stops here either, and a restart doesn't ask about the others again.
The same gap then says `4 of 9 claims about leads have no rating: timeout: 4`. It counts every claim without a rating,
whatever the cause: also undecided answers, a missing source line, an unreadable source and an answer without a usable CVSS
rating. Only what the budget didn't reach has a gap of its own (below). Claims without a rating are held as `not_scored` and not
vetted, except those that are known to be exploited or about an open password or key: they go on.

A model that breaks late would stay below that share for a long time, and in a large review until the end. So the share
also holds for the last issues in a row. There are as many of them as it takes for 10 to be the share, 100 at `0.1`, and
never fewer than the share of all issues, 5,000 of 50,000 leads. The second part keeps a folder of files that the model
refuses from ending a large review. The message then says "11 of 100 leads in a row".

- For leads the row goes by the order in which they are asked about, second looks and second opinions included, and it is
  checked while the first check still asks. The leads that were not asked about yet cost nothing. Because the order
  doesn't depend on when an answer arrives, a restart with the stored answers comes to the same verdict.
- For claims it is the claims that were rated last, checked after each package. `merge.claims` looks at all claims only.
- Timeouts and provider errors don't count here. They count in the share of all leads, and when they come in a row,
  [the second model takes over](#first-check-of-every-lead) or the job stops.

A budget that ends before every claim has a score doesn't stop the job, but it leaves the review incomplete. The job then
ends `COMPLETED_WITH_GAPS` with the gap `claim_scoring_unfinished`, or `club_claim_scoring_unfinished` for the claims of the
club. The gap gives the number of claims that were never asked about, the final report names it under
`claims_not_scored`, and `merge.json` lists those of the hunt and the lead
packages under `accounting.claim_scoring`. `job_independent_review_club` can end with `club_claim_scoring_unfinished`, too: when
the budget for its ratings ends, or when its deadline passes before every claim has a score.

The share is `0.1` in `appsec-review.toml`. With one lead in ten open, the model or the prompt is at fault and not the
leads, and a review that passes over a tenth of them looks more complete than it is. It is a share and not a number, so
it means the same for a small and a large target. Stopping costs little, because the answers are stored: a restart asks
the same model only about the open leads. To go on without them, raise the share. Another model in `models.first_check`
is asked about all leads.

### A limit on the questions of a run

`max_questions` limits how many scoring questions a whole run asks: about the leads, the claims of the hunt, the claims
about leads and the claims of the club, in all jobs together. The default is `"all"`, no limit. With a number, a job stops
with `ScoringLimitError` before it asks a question that would go over it. No lead or claim is left out or passed on without a
rating because of it. The message gives the number per part. The answers so far are stored, so a restart with a higher
number asks only the rest.

The number is what the run asks at most for the leads and claims it knows at that moment:

- A lead or claim counts once. A restart, a second attempt and the switch to the second model don't count it again. A
  changed lead or claim, and another model in `models.first_check`, are new questions. So is a lead whose evidence has a line of
  more than 200 characters if its answer is from a version that cut such lines, and one whose function has braces that
  differ between `#if` branches. All other stored answers stay valid.
- A second opinion counts from the start wherever it is possible, and is taken off again when the first answer needs none.
  One is possible for every lead that "does not look real" would set aside, so the number is up to twice the number of
  these leads. When not both critical and high are vetted, one is possible for every issue ([why](#first-check-of-every-lead)).
- A second look at a lead counts once the first one asked for more source. The rounds of the third look don't count.
- Questions that are repeated after an unusable answer, reachability questions and the severity triage don't count.

The claims of a package are known only after its hunt. So a limit that is too low can stop a run whose hunt is already
paid for. To choose one, read `run_questions_at_most` in the run log of an earlier review of the same target. It is in
`INFERENCE_REVIEW_FIRST_CHECK_ESTIMATED` for the leads and in `PRE_VETTING_ESTIMATED` for each package of claims, and the
highest one is the number of the run. `null` there means that the number is unknown. One request holds several questions, so
this isn't the number of calls. The call budgets of the jobs stay as they are, one for each job.

The questions are counted in `runs/<run-id>/data/scoring/questions.sqlite`. If this file can't be used, because it is
damaged, read-only or held by another process for more than a minute, it depends on the setting:

- **With `"all"`** the job goes on. The run log has one `SCORING_QUESTION_COUNT_FAILED` with the file and the error, and
  `run_questions_at_most` is `null` for the rest of the run, also when the file works again later: the questions that were
  asked meanwhile are missing in it. `data/scoring/incomplete.json` keeps this for later processes. If that can't be written
  either, the log says so. Then only this process knows, and later numbers of the run can be too low.
- **With a number** the job stops with `ScoringLimitError`, because nothing else can keep the limit. The message names the
  file. If it is read-only or held by another process, repair that and restart. If questions are missing in it, because it is
  damaged or was `"all"` before and couldn't be used, no limit can be kept in this run any more. Go on with `"all"`, or start a
  new run with the limit. Stored answers aren't asked for again in either case.

Don't delete the file. A deleted or replaced one counts as incomplete: its name is also in `questions.id` next to it. Only
if the whole folder `data/scoring` is deleted, the run can't notice it and counts from zero.

### What the job records

`lead-triage.json` carries the block `first_check` with one row per in-scope lead, the batches and the counts.
The counts of all states in the table must add up to `in_scope_leads`; otherwise the task fails. Leads without a
decision, admitted or not, leave the job `COMPLETED_WITH_GAPS`. The block's `estimate` is written before the first
call and also goes to the run log (`INFERENCE_REVIEW_FIRST_CHECK_ESTIMATED`). Its `run_questions_at_most` is the number of
[the whole run](#a-limit-on-the-questions-of-a-run) at that moment. `counts` holds the leads per severity
(`score_*`), the leads without a rating per cause (`score_unscored_<cause>`), the second opinions asked for and the
outcomes of `not_real` (`not_real_confirmed`, `not_real_disputed`, `not_real_missing`). `sources` has the same per
scanner: leads, rated, unscored and why, second opinions, how many of them changed what happens, and how many only the
CERT tag asked for (`second_opinions_by_cert_severity`). `critical_types_set_aside` has, per CWE that usually has a
critical impact, the leads that a model's answer set aside, by state: what a rule that always keeps such types would
have brought back. A lead with two such CWEs counts under both; `counts.set_aside_critical_type` counts it once, and its
row names them in `critical_types`. Leads rated by their CVSS score are not part of it. The run log has the same numbers
(`INFERENCE_REVIEW_LEADS_FIRST_CHECKED`). Model calls, tokens and cost appear under the tasks
`lead_first_check` and `lead_third_look`, apart from the severity turns. `third_looks`, `third_looks_settled` and
`third_looks_failed` count the leads of the third look.

The run-owned `lead-triage.json` artifact records every deterministic decision, bounded model batch,
request hash, attempt, result, unresolved gap, pinned guidance identity, model profile, and catalog
identity. Each final finding carries the severity records of the finding-lead packages that proposed
its claim, and the inference-review handoff carries the triage artifact hash and summary counts.

## Configuration and recovery

The `[jobs.job_inference_security_review.settings.triage]` table in `appsec-review.toml` controls the
switch, batch size, model profile, excerpt and reason bounds, and deterministic rules. Every undecided lead gets its
turn; the former lead cap `max_leads` is still read from older frozen configurations and has no effect.
The artifact's `counts` report `unknown_leads`
(leads reported unknown), `assessed_leads` (rows with an assessment) and `reported_known_assessed`
(leads with a known reported severity that a deterministic step assessed as well).
Changing any semantic setting invalidates the affected triage fingerprints. Set `enabled = false`
to restore unassessed `unknown` ordering while retaining an explicit disabled artifact.

The `settings.first_check` table holds the first check's switch, batch size, line bounds, model profile
(`settings.models.first_check`), the model for an outage, one switch for the leads that are checked although admission takes them, and three for what
the check admits:

- `check_admitted` (`all` in `appsec-review.toml`): `none`, `assessed` or `all`, as described
  [above](#first-check-of-every-lead). A configuration without it, as a run frozen before it existed has,
  means `none`.

- `admit_true_but_harmless` (default `false`): what happens to a lead whose report holds without a visible effect
  when all five levels are vetted. `true` admits it; `false` records it as `true_but_harmless_not_admitted` with the
  model's reason, not as rejected. With fewer levels the rating decides, and the switch only changes the state's name.
- `admit_undecided` (default `true`): `false` keeps out the undecided leads whose own function was shown whole;
  undecided leads without source, or with only a part of it, are admitted in any case. Without a rating they are still
  held as `not_scored` while severity filters.
- `admit_not_real` (default `false`): `true` admits the leads that don't look real as well. The model's answer stays on
  record. With fewer than all levels vetted, the rating can still set such a lead aside.
- `max_unusable_share` (`0.1` in `appsec-review.toml`): the largest share of the asked leads, and of the claims, that may
  stay without a usable answer, over all of them and over the last ones in a row, see
  [above](#when-too-many-answers-cant-be-used). `1` switches the limit off, and so does a configuration without it, as a
  run frozen before it existed has. Then a job also goes on when none of its claims has a rating.
- `max_questions` (default `"all"`): the most scoring questions of the whole run, see
  [above](#a-limit-on-the-questions-of-a-run).
- `second_opinion_profile` (`second_opinion` in `appsec-review.toml`, empty when it is missing): the entry of
  `settings.models` that gives the [second opinions](#the-second-opinion), for leads and for claims. It must exist and have
  `max_queries = 0`. Use another model than the one of `model_profile`. The result has it as `second_opinion_profile`. A
  run that was frozen without it takes it over at a restart. Stored first answers stay valid; the second questions are
  asked again, this time to the other model.
- `outage_fallback_model` (default empty, no second model): the model that answers the remaining leads when the
  profile's model can't be reached or its rate limit never clears. It uses the same provider, reasoning and limits. `copilot-dev` asks
  `gemini-4-hydrogen` and falls back to `claude-haiku-5.5`.

A profile can override each of them, for example with
`[jobs.job_inference_security_review.settings.first_check]` and `admit_not_real = true`. The answers don't
depend on the switches, so changing one asks no model again about a lead it already answered; a wider
`check_admitted` asks only about the added leads. A changed vetting setting reuses the answers too; it asks
only about the leads that now need a second answer or a cited line. Without the table the check is off, as in runs frozen
before it existed; a table without a switch means its default. While `[vetting]` filters by severity or reachability,
a configuration with the check off is refused: its leads would be vetted without a rating. All its settings and the
profile's provider, model and reasoning are operational: a continued run can switch the check on, change its model or
change what it admits.

When `unresolved` is nonzero, inspect the lead rows and batch gaps in `lead-triage.json`:

- `triage_unresolved:insufficient_context`: improve accepted source mapping or leave the uncertainty;
- `triage_unresolved:uncited_numeric_reasoning`: the model reasoned about ranges, bounds, wrap or
  loops without citing a supplied tool fact; read the row's `numeric_reasoning` block, and leave the
  lead unknown until a tool supplies the fact;
- `triage_failed:timeout` or `triage_failed:provider_error`: restore the configured Haiku provider and rerun;
- `triage_failed:invalid_output`: inspect the two bounded attempts and the recorded validation errors;
- `triage_failed:request_too_large`: the excerpt of a single finding is too large. Lower the excerpt bound, or raise the
  profile's input limit;
- `triage_skipped:max_leads`: only in runs from before the cap was retired.

For the first check, look at the rows of `first_check.leads` and these gaps:

- `first_check_failed:source_unreadable`: the lead's source is in the accepted indexes but could not be read; the
  row's reason says why (a missing target mount, a changed file, a lookup out of time). Repair that and rerun;
- `first_check_failed:<cause>`: `timeout`, `provider_error`, `provider_unavailable`, `overloaded`, `rate_limit` and
  `budget` are worth a rerun; for `request_too_large` lower the line bounds or raise the profile's input limit; for
  `missing_item`, `duplicate_item`, `invalid_item`, `uncited_item`, `unbacked_rating` (a rating below the setting
  that names no shown source line), `invalid_output`, `refused` and `model_token_limit` inspect the recorded attempts. A lead that alone was over the
  input limit has then been asked up to three more times with less code, by the size that the model counted;
- `first_check_undecided:needs_more_context`: the last look was not enough; the row's `missing` names the fact;
- `first_check_undecided:no_further_source`: the accepted evidence holds no more source for this lead;
- `first_check_undecided:own_code_not_whole`: not all of the lead's own code could be shown, so the answer can't set the lead aside.
  A higher input limit of the profile helps;
- `first_check_no_source`: the lead points at no source text, and its record did not settle it;
- `<step>: <number> <family> leads have a path and a line, but came without source: <reason>`: the record had no location and
  the recorded path gave no source, for example because the file isn't in the snapshot or has no such line. The first check also
  lists them in `first_check.source_not_read`. A lead without a path and line is not counted here;
- `first_check_undecided:not_admitted`: undecided and left out by `admit_undecided = false`; a person decides.

Undecided leads that have a rating are treated by it. Leads without one are held as `not_scored`, unless they are KEV-listed,
or go to the full review when all five severities are vetted. The gap says that nobody judged them before.

Cache entries are content-addressed by the lead input, rule table, model binding, prompt, and pinned
reference context. A changed input is never silently reused.
