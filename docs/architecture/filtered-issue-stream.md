---
title: "The filtered issue stream"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_detailed_finding_report", "job_dossier_publication", "job_final_publication_gate", "job_final_report_publication", "job_independent_review_club", "job_inference_security_review", "job_lean_finding_verification", "job_poc_generation", "job_remediation_planning", "job_remediation_validation", "job_source_only_judgment"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# The filtered issue stream

A large game gives far more potential issues than a review can examine one by one. So every issue is scored
first, and only the critical and high ones that untrusted input can reach are examined further. All of the
expensive work after that takes its issues from one place: the filtered issue stream.

```mermaid
flowchart LR
  sast["SAST leads and hunt"] --> score["Severity score"]
  club["Review club"] --> score
  score -->|"reaches the setting, kept for its type, or can go without a score"| reach["Reachability"]
  score -->|"no valid score"| held
  score -->|"below the setting"| aside["Set aside, listed in the reports"]
  reach -->|"reachable, or not known"| vet["Challenge, refutation, verification, judgment"]
  reach -->|"no route found, not ruled out"| held["Held, listed in the reports"]
  reach -->|"a model closed every way in"| aside
  vet --> final["Severity after vetting"]
  final -->|"reaches the setting"| stream["Filtered issue stream"]
  final -->|"below the setting"| finding["Ordinary finding in the reports"]
  stream --> later["Source-only judgment, attack chains, proofs of concept, remediation, Lean"]
```

The code is in [`review/issue_stream.py`](../../src/appsec_review/review/issue_stream.py). `decide` holds the
rule, and `filtered_issues` is the only reader for the stages after it.

## What goes on

Severity decides first, then reachability. An issue without a severity score is held; only one that is known to be
exploited or is about an open password or key goes on with a mark. An issue whose reachability isn't known goes on with a mark, unless the reachability step can name why it
doesn't know.

| What is known | Goes on? | Shown in the reports as |
| --- | --- | --- |
| The upper end of the severity range is below the setting | No | "not vetted" |
| No valid severity score after all tries: a tool's lead, or a claim of the hunt, of a lead package or of the club | No, it is held | "not scored (no valid rating after all tries)" |
| The same, but the issue is known to be exploited (KEV list), or it is about a password or key that lies open | Yes | "severity not rated" |
| Only a model rated it below the setting, and its weakness type is usually critical (SAST claims only) | Yes | "rated below the setting, kept for its weakness type" |
| The code shows a way from untrusted input to the issue | Yes | |
| A model confirmed the steps that the code alone doesn't show | Yes | "reachable by model judgement" |
| Reachability is neither shown nor ruled out | Yes | "reachability unknown" |
| The analysis found no route from untrusted input to the issue | No, it is held | "no route found, not ruled out" |
| Reachability isn't known, and a named fact is missing on every path to the issue | No, it is held | "no route found, not ruled out (missing fact: class of the object)", for example |
| The same, but the issue's weakness type does harm without any input, such as a certificate that isn't checked | Yes, without a question | "reachability unknown" and "a named fact is missing, kept for its weakness type" |
| The issue is in a C or C++ file that every analysed build records as not compiled | No, it is held | "route not checked, the file is in no analysed build" |
| The same, but the issue is known to be exploited | Yes, without a question | "reachability unknown" |
| A model closed every way in, each with cited source lines and twice independently | No | "no input path found (model-judged)" |

The setting is `[vetting] severities`, by default critical and high.
[Which issues are vetted](../operations/job-tuning.md#which-issues-are-vetted) explains how to change it.

An issue that doesn't go on is **set aside**. It keeps its score, place and reason in the reports and counts in
the totals. Nobody examined it further, so no text may call it false, rejected or safe. It isn't in the claim
ledger and doesn't count against the limit of finding packages. For an issue that is **held** the same applies, and the
reports say that it isn't ruled out. [Held issues](#held-issues) explains when that happens.

There is no limit on the number of issues, neither for those that go on nor for those set aside.

### Severity

The score is a range from a lower to an upper end. `basis` says where it comes from:

- `model`: a model gave the range. `lines` are the source lines it named.
- `cvss`: the range is a published CVSS score that no model judged.

A model can rate an issue too low. So a claim of the hunt or of a lead package goes on even below the setting if
its weakness type is usually critical, for example an out-of-bounds write. It keeps its real rating. Issues of the
club and leads without a package don't have this rule. They are set aside, and the totals say how many of them there
are for each weakness type.

[The scorer](inference-security-review.md#score-before-vetting) decides this, and `Rating.from_score` takes over its
decision. In the rating, `critical_type` names the usually critical type of an issue that a model rated below the
setting, and `goes_on` says whether it is kept for that. `cause` is a short code for why an issue has no score.

The leads of tools are scored before lead packages are built. A lead below the setting gets no package, so it
never becomes a claim. It is still in the list and in the totals, with its score, place and tool.

An issue that has no valid score after all tries doesn't go on either, whatever the cause: a refused or unusable answer,
a missing second opinion, no source to show, or an advisory without a usable CVSS score. A lead then gets no package, and a
claim isn't vetted, also if its weakness type is usually critical. The outcome is `not_scored`, and nothing is asked about
its reachability. The list shows the cause and, for a lead, the severity that its tool reported (`rating.reported`), which
is no score. A restart asks the models again about each issue without an answer. Two kinds of issues go on without a score,
marked "severity not rated": one that is known to be exploited, because it is never rated below high, and one about a
password or key that lies open (`SECRET_TYPES`, or a finding of a secret scanner). With all five severities listed, no
score is needed and every issue goes on.

If too many issues of a review have no usable answer,
[the job stops](../operations/lead-severity-triage.md#when-too-many-answers-cant-be-used) instead of holding them all. If it
goes on, the gap `claim_scoring_unrated` (for the club `club_claim_scoring_unrated`) says how many claims of a lane or of the
club have no rating, and why.
If the call budget ends before every claim has a score, the review isn't complete: the job ends `COMPLETED_WITH_GAPS`, and
the gap `claim_scoring_unfinished` (for the club's claims `club_claim_scoring_unfinished`) says how many claims are open.
The club rates its claims in its own job with a second budget of the same size, so with the club the limit is up to
[twice the setting](../operations/job_independent_review_club.md#model-usage).

### Reachability

The reachability step gives each issue a state. What the code shows and what a model judged are separate states and
are counted separately.

| State | Decision | What it rests on |
| --- | --- | --- |
| `reachable` | goes on | Data flow (`data_flow`) or calls (`call_path`) from code that handles untrusted input |
| `model_judged` | goes on | A path on which a model confirmed at least one step, with cited lines |
| `unknown` | goes on | Nothing decided it. `reasons` and `open` say why |
| `set_aside_by_model` | set aside | A model answered no for every way in, twice and with cited lines |
| `no_route_found` | held | The analysis found nothing in the analysed builds that leads to the function |
| `missing_fact` | held | Every path to the function lacks a fact that the analysis can name, and the weakness needs input to do harm. `reasons` has the names |
| `file_not_built` | held | Every analysed build records that it doesn't compile the issue's C or C++ file, so nothing shows whether a program contains its code |
| `file_not_parsed` | held | tree-sitter has no usable output for the file, so nothing confirms which function the line is in |
| `not_reachable` | set aside | The same as `no_route_found`, but only with `not_reachable_is_proof = true` |

None of these states shows that input arrives unchanged. A missing decision, or one that can't be read, counts
as `unknown` and says so in `reasons`.

#### When reachability can't be decided

The step needs a program store for every C++ database of the run, and tree-sitter's output. Without them it can set nothing
aside or hold it, and every C++ issue that is severe enough would be paid for. So the review stops with
`ReachabilityMissingError` before its first model call, also before the leads are scored, in each of these cases. The
review club has the same check and stops in the same way before its own first model call.

- **No C++ database:** the target has C or C++ files, but the run has no CodeQL result, or its result has no C++ database. That
  happens when the native build failed, for example. Every C or C++ file counts, headers and third-party code too.
- **No program store:** the database's store wasn't built or published, or it has a format that this version doesn't read.
- **One of several C++ databases has no store:** the callers of a function could be in the missing one.
- **No tree-sitter output:** nothing confirms that a line belongs to its function. If only some files have no usable output,
  the review goes on and holds their issues ([held issues](#held-issues)).

The error names the database or the output that is missing and which job to run again: `job_program_reachability` for a
store, `job_tree_sitter_ast` for the parser's output. In a configuration without `job_program_reachability`, it says to add
[that job](../operations/job_program_reachability.md). If there is no C++ database, the summary of
`job_codeql_analysis` says why. A review of a target without C or C++ files needs no database and no store.

`[vetting] allow_missing_reachability = true` lets the review go on. It then vets every C++ issue that is severe enough,
and says why in `reachability_limits` of its summary, as a named gap, in the metrics, and in the telemetry report above
the numbers.

A program store can also be usable and still not decide every C++ issue. The review goes on then, and
`reachability_limits` names the store in the same places:

- **It is incomplete:** calls can be missing in it, for example because a query result had rows that couldn't be joined. An
  issue that nothing leads to is held as `missing_fact` with `other_recorded_gap`, and not as `no_route_found`. With
  `not_reachable_is_proof = true`, it goes on as `unknown`.
- **Code that may run has calls without a known target**, which is so in most programs. No issue in such a program is `not_reachable`. One that
  nothing leads to is held as `missing_fact` with `target_of_an_open_call`, or goes on as `unknown`, in the same way.
- **It knows no function that gets untrusted input:** no issue in this program can be `reachable`. That is right for a program
  that only reads its command line, for example. Otherwise declare its entry points
  ([that job](../operations/job_program_reachability.md) says how).

`plan-resume` and `plan-repair` print the same sentences before a run starts, under `vetting` with the severities that
will apply, the program stores that will be used, and whether the review will stop. They do so whenever
`job_inference_security_review` runs again. If the run builds the stores itself, `program_stores_note` says so. The plan
doesn't read the list of source files. So if there is no C++ database, it says what happens if the target has C or C++ code.

#### A configuration without the table

A run that was frozen before `[vetting]` existed has no setting that says which issues may be paid for. The review of such a
run stops with `VettingNotConfiguredError` before its first model call, and the plan says so. It goes on once the run is
restarted with a configuration that has the table, also if that table switches both steps off. A finished review of such a
run vetted everything. It stays readable, and the later jobs and reports take all of its issues.

### Held issues

The [reachability analysis](reachability-core.md) is new, and its results aren't confirmed yet. If it finds no route to
an issue, that is a result of the analysis and not proof. It can also name what it lacks to answer, for example the class
of an object whose virtual function is called (`class_of_the_object`). `FACTS` in
[`reachability/unknowns.py`](../../src/appsec_review/reachability/unknowns.py) lists these facts.

`[vetting] not_reachable_is_proof` decides what happens to such issues:

| | `false` (default) | `true` |
| --- | --- | --- |
| No route found | held as `no_route_found` | set aside as `not_reachable` |
| Every path lacks a named fact | held as `missing_fact`, unless its weakness type does harm without any input; no model is asked about it | a model is asked about the steps that aren't known; without a clear answer the issue goes on |

With either value, an issue is held as `file_not_parsed` if tree-sitter's output has nothing for its file, or was made from
another version of it. Nothing confirms its line then, so no model is asked about it. `reachability_limits` in the summary
says how many issues this holds. Only a proven path lets such an issue go on (`reachable`). An issue on a line that no
function of the program contains isn't affected.

An issue in a C or C++ file, source or header, that every analysed build records as not compiled
(`source_file_not_compiled`) is held as `file_not_built`, and no model is asked about it. `reachability_limits` says how many
these are. `[vetting] allow_files_not_built = true` lets them have
[a question of their own](reachability-core.md#issues-outside-functions) instead, and they go on unless a model rules
every way in out.

One build that says anything else is enough for an issue not to be held as `file_not_built`. Such issues go on, with at most
that one question. `steps.reachability.without_a_function` in the summary counts two kinds of them by name:

- `no_function_at_the_place`: a build has the file, but no function at the issue's line. Often the line is in code that this
  build switches off with a condition.
- `path_without_function_or_gap`: no build has a function in this file, and none says why. A store without the list of its
  build's files has no row for a compiled file that nothing mentions, such as a header that only has types or macros. It
  answers the same for that file as for a path it has never seen, so this number mixes the two. With the list, such a header
  counts as `no_function_at_the_place`. It doesn't prove that the paths of the issues and of the stores are spelled
  differently. `reachability_limits` names it.

Two more things to know:

- A function that a built file only declares, a file that was compiled but is missing in its database, a file that another
  compiler builds, and an incomplete program store aren't meant either: these issues go on as `unknown` with that reason.
- This setting and `allow_missing_reachability` don't depend on each other. If the review goes on without tree-sitter's
  output, these issues are still held. If it goes on without one of the program stores, they aren't, because the missing build
  may have the file.

A held issue is scored and listed, isn't vetted, and reaches no later stage. The totals say how many issues are held for
each reason, how many of them are critical or high, and how often each fact is missing. So the reports show what a better
analysis could still bring into vetting.

The type of weakness decides only one thing here. Some types do harm without any input: a certificate that isn't checked, weak
encryption, missing authentication
([the whole list](reachability-core.md#items-that-no-answer-is-about)). An issue of such a type isn't held for a missing
fact, because its code may well run, and no route from untrusted input is needed. It goes on as `unknown` with the reason
`missing_fact_kept_for_type`, and no model is asked about it. The mark "a named fact is missing, kept for its weakness type"
counts these issues, for SAST and the club separately. An issue has it only if nothing else lets it go on. All other
reasons hold issues of every type: if the analysis finds no route at all, nothing shows that the code runs.

Passwords and keys that lie open, hard-coded or stored or sent in the clear (`SECRET_TYPES`), and claims about a finding of
a secret scanner are never held here: they skip the reachability step and always go on.

An issue that is known to be exploited isn't held for a file that isn't built. It goes on as `unknown` with the reasons
`known_exploited` and `source_file_not_compiled`, so the totals count it. The other reasons hold it like any other issue.

An issue is only held as `missing_fact` if the program store itself is complete enough to say so. These issues go on as
`unknown`, as they do with `true`, if tree-sitter parsed their file:

- untrusted input possibly reaches the function, or the function that starts the path is only possibly an entry point;
- a path to the function exists that lacks no named fact;
- a built file only declares the function, and no analysed build has its body;
- no function was found for the issue, or a second parser puts the line in another function;
- another build could reach the place, and its gaps don't name a fact;
- a C++ database has no program store, and `allow_missing_reachability` lets the review go on.

#### The places of an issue

A finder can name the wrong function, or only a file. So an issue isn't judged only where its finder puts it. The gate
does this in the same way for claims of the lanes, tool leads and propositions of the club:

1. It asks about the finder's places first, on their own. The questions about them don't depend on the rating, so paid
   answers stay usable.
2. If input reaches one of them (`reachable` or `model_judged`), that decides.
3. Otherwise it adds the functions around the lines that the severity rating cites, and around the exact source lines that
   the claim cites as evidence, for a proposition the rest of the evidence that the club admitted. Each function counts
   once. No line is taken from free text.

[`cited_code.py`](../../src/appsec_review/review/cited_code.py) finds the functions of a cited line:

- A lambda or a member of a local class is a place of its own, also inside the finder's function. The program store has it
  as its own function too, and input can reach it although nothing calls the function around it.
- A range counts in every function that it touches. If these are more than 10, only its first line is looked up, and the
  rest of the range is one more place: `unknown`, with the reason `cited_range_too_long`.
- If the parse of the file is in doubt at the line, the line isn't taken for one of the finder's function.
- The name of a further place is only shown, and nothing is decided by it. It is empty if the text leaves a doubt about it.

The best place decides: `reachable`, then `model_judged`, then `unknown`. An issue is held only if every one of its places
is ruled out, and an answer counts only for the place it was asked about. So a further place can let an issue go on, but
never holds one:

- A cited line in no function is `unknown` with the reason `no_function_at_cited_line`. No model is asked about it.
- The exception for a library that is known to be exploited holds at each place: if one of them is in no build, the lead
  goes on, whatever was found at the others.
- A model is asked about the further places only if the issue would be held without them and none of them is `unknown` for
  that reason or for `cited_range_too_long`. In all other cases the gate only looks up whether the programs show a route
  to them, which costs nothing.
- A fault of the machine during the look-up stops the job. It never counts as a missing place.

A cited line can be mere support for the rating, such as a caller. An issue can then go on although nothing reaches the
fault itself. The gate accepts that, because it is worse to set a real defect aside.

#### The places that reports show

The trackers, the dossiers, the detailed and the final report and `findings.sarif` take the places of an issue from
[`shown_places.py`](../../src/appsec_review/review/shown_places.py), in this order:

1. At most three places of the defect that a verifier or the judge cited with exact lines and whose answer confirms the
   issue. Those at the lines of the severity rating come first. A finder's citation or one of a whole file doesn't count.
2. The places of the gate that keep the issue open.
3. The places at which the issue would only be held (`no_route_found`, `missing_fact`, `file_not_built`, `file_not_parsed`).
   They stay affected locations and carry a note that says what is missing.
4. Places that were cited by a verifier or a judge that didn't decide, with a note that says so. They need another place that
   is still affected, or an issue without judged places, and are never shown at a place that the gate set aside.
5. The finder's own places instead of 2 and 3, if the gate judged none.

At most four places are shown in all. The rest of the gate's places are counted in a remark. One place can go before the first
group: a verifier often cites only the start of the function. If no confirmed place is at a line of the rating, but a verifier
that didn't decide cites such a line and the gate has it as open, that line is first.

**What a verifier cited counts only as much as its answer.** `confirmed` and `supported` confirm, as does a judge's
`red_correct`. The places of a verifier that rejected the issue (`contradicted`, `not_reachable`,
`not_exploitable_in_observed_configuration`, a judge's `blue_correct`) aren't shown. Everything else is undecided, also an
answer that can't be read and a verifier model that both confirmed and rejected the same claim.

**Wide ranges.** A citation of 60 lines or more is left out if a confirmed or open place in it is more exact.

**Reported and set aside.** If the first line shown isn't the start of one of the finder's places, the finder's is kept as
"First reported at". Only a place that the gate really ruled out (`not_reachable`, `set_aside_by_model`) is listed as "Set aside
for this issue" with the reason, and never as an affected location. If a verifier confirmed the issue at such a place, it is
shown with that reason. An issue that is set aside as a whole stays at the finder's place with these remarks.

**Paths.** A path is shown with `/`. One that is absolute, has a drive letter or leaves the target with `..` isn't shown, and
neither is a negative line. A remark counts them with the reason. If one of the issue's paths is written with `\`, upper and
lower case are the same for that issue.

**Damaged data costs only the issue it belongs to.** If the gate's row or one of its places can't be used, that issue is shown
at the finder's places. If a verifier's receipt or citations can't be read, only its places are missing and the gate's are
shown. Both are gaps named `places_in_reports`, at most 20 one by one and the rest as a number. The publication gate and the
dossier job record them in `gaps.jsonl`, and the trackers have them as `place_gaps` in their JSON. A fault of the machine while
reading, such as full memory or too many open files, isn't damage: it stops the job. The publication gate still refuses a
`records.jsonl` that it can't parse.

| Report | Where the first place is | Where the remarks are |
| --- | --- | --- |
| Hunt and blind tracker, verifier leads tracker | Location and functions of the row | `location_remarks` and `other_locations` in the JSON, the record's details in the HTML |
| Final report | `primary_location` and the location in the list of issues | `places` of the gate's scope view |
| SARIF | `locations`, further places in `relatedLocations`. The dossier's place if SARIF can't hold the first one | Message of the related location |
| Detailed finding report | First of `affected_locations` | Provenance notes |
| Dossier | First code excerpt | None |

The text of the final report (`final-report.html`) names the first place but doesn't say yet that it isn't the reported one.
The trackers' statistics by file and area count the places shown, so they differ from those of a run without `places`. The
tracker for critical SAST alerts shows the line that the tool reported. A run whose gate recorded no `places` is shown
as before, at the finder's places.

### The club's propositions

`job_independent_review_club` rates its propositions and checks their reachability itself, after a team has settled an area
and before Embedded Blue challenges anything ([`club_gate.py`](../../src/appsec_review/review/club_gate.py)). It uses the scorer,
the models and the settings of `job_inference_security_review`, so an issue gets the same answer in both jobs. The club stays
blind: no team member sees a rating or an answer about reachability.

A proposition that doesn't go on gets no challenge. The club still publishes it in `verifier_handoffs`, and `issue_decisions`
there gives the decision on each proposition with its rating and reachability. The review job then takes all of the propositions
into its one stream. It keeps a valid rating from the club if it would have asked for it in the same way: with the same
scoring models, prompt and settings (`scored_with` in `issue_decisions`). It asks about all other claims, those of an older club
result without `scored_with` included, and counts them by reason
([restart costs](../operations/recovery-repair.md#whole-job-recovery-for-job_independent_review_club)).

The propositions of one area are settled together, and the areas side by side. If several teams or areas make the same
statement about a place, it is one proposition, and it goes on as soon as one of them does.

**One function can have several faults of the same type.** Two propositions about the same function with the same weakness
type and predicate are copies only if their statements are equal apart from spacing. Any other statement stays a proposition
of its own, also if it may be the same fault in other words. It is rated, challenged and verified by itself, with the
evidence and the readers of its own, and one of them never decides about another one:

- `same_place_as` in `verifier_handoffs` names the other propositions about the same place. No verifier is told.
- One statement, the one with the lowest hash, keeps the claim ID that comes from the entities, the weakness type and the
  predicate. Every other one gets a claim ID that is also made from its statement. A claim that is the only one with its
  claim ID keeps it.
- The leads tracker shows each statement with its own verdict and links the others. Every count of propositions counts
  statements. Next to it is the number of places, so that several statements about one place don't look like more faults
  (`verifier_handoff_places` in the club's accounting, `places_*` in the `counts` of the club verification report).
- A lane can have a claim about such a place too. It is the same issue only if it says the same, apart from spacing. Then the
  club's statement has the lane's claim ID, both proposals are in one record, and the lane's verdict is the one that counts.
  Any other club statement is an issue of its own: with its own rating, verdict, finding and claim ID, whatever became of the
  lane's claim. The lane's claim keeps its ID. `same_place_lane_claims` of the statement names it, in the report, in the
  promoted finding and in the leads tracker. `places_shared_with_lanes` counts those places. They aren't further ones.
- The club doesn't see the lanes, so the review job gives those IDs after the verifiers have answered. No question depends on
  them. In `verifier_handoffs` and `preverified-propositions.json` a statement keeps the ID that the club gave it, and the
  `proposition_id` is the same everywhere. A review that finished before this rule is read as it was: there a statement with
  the claim ID of a lane's claim wasn't promoted. A new attempt of the review job promotes it and uses its paid answers again.

- **What the scorer sees:** the whole functions that the claim is about and those that hold the evidence the club admitted
  for it. A function longer than `reach_judgments.max_function_lines` is shown in consecutive parts of that length, not cut. If
  one request can't hold them all, the parts with the evidence stay.
- **Reachability** is checked at the places the claim is about and at the lines that its rating and its evidence cite
  ([the places of an issue](#the-places-of-an-issue)). A claim without any place stays `unknown` and goes on. So does one
  whose questions were still open when the club's time limit was over: no question starts after that, and the review job
  asks them.
- **A rating without source** never counts as low, because a rating below the setting has to name a line it was shown. Such a
  claim has no valid score and is held as `not_scored`.
- **An open password or key** goes on without a valid score and is marked as unscored, as in the other lanes. The club has no
  scanner that could say what a claim is about, so its weakness type decides, or the claim's own words.
- **Known exploitation** can't be taken into account, because the club doesn't see that list.

A proposition that is set aside gets no verifier and causes no gap. The club verification report lists it under `not_vetted`
with its rating and reason. `counts.not_vetted` counts these, and `counts.propositions_total` includes them.

#### The same claim in other words

A team lead that answers an area again after a challenge can state a fault anew, and two areas can find one fault. Each
verification costs several calls of two models, so the review job sends only one of the propositions that say the same
([`claim_repeats.py`](../../src/appsec_review/review/claim_repeats.py)). The club's result stays as it is. Two propositions
are one claim if all of this holds:

- They have the same kind of fault (`security_predicate`). The CWE may differ, for example CWE-639 and CWE-862.
- Everything that one is about, the other one is about too. Entry points only count if there is nothing else, because they say
  how the input gets there.
- Their ratings name the same line, at most two lines apart, and at least 30 % of their words are the same. If one of them
  has no rated line, 40 % of the words have to be the same.
- Their statements don't each name a function that the other one lacks. Two claims from one template can differ in nothing else.

The best one is verified: first by rating, then a known route before an open one, then one that the club challenged, then the
one with more evidence. Every other one is compared with that one itself: if A is like B and B is like C, A and C still aren't
one claim. A wrong join loses a finding and a missed one costs only a second check, so every doubt keeps two claims apart.

This was measured on the 421 propositions of one review that passed the gate. All groups that the rule joins, and the pairs
just below it, were read by hand:

| Least share of common words at a common line | Claims saved | Wrongly joined |
| --- | --- | --- |
| 25 % | 52 to 54 | 0 |
| **30 %** | 47 | 0 |
| 35 % | 39 | 0 |
| 40 % | 26 | 0 |

Different faults at a common line had up to 23 % of their words in common. Without a common line it was up to 39 %, even for
different faults, so the words alone don't say enough. About 25 repeats stay apart with this rule: most of them have another
predicate, another function or few words in common.

A joined proposition isn't dismissed, and it isn't checked either. It is listed under `not_vetted` with the outcome
`same_claim_as_another` and the proposition that stands for it in `represented_by`. That one's row has the joined ones in
`stands_for`, with their functions and lines, so a confirmed finding can name the other places. The issue gate's own record
still says `passed`. `counts.same_claim_as_another` says how many of `counts.not_vetted` these are. If the verifiers refute the
claim that stands for them, the joined ones have no answer of their own.

#### A limit on what is verified

Without a setting, every claim that passed the gate is verified once. The optional table
`[jobs.job_inference_security_review.settings.club_verification]` leaves claims out
([`verification_queue.py`](../../src/appsec_review/review/verification_queue.py)):

| Setting | Default | Effect |
| --- | --- | --- |
| `known_route_only` | `false` | Only claims with a known route from untrusted input. A claim about an open password or key has no such route, so this leaves it out too. |
| `min_floor` | `""` | Only claims whose lower end of the rating is at least this severe. |
| `min_ceiling` | `""` | The same for the upper end. |
| `max_claims` | `0` | At most this many claims. `0` is no limit. |

The claims are taken in this order: a known route before an open one, then the more severe lower end, then the more severe
upper end, then the id. Claims that say the same count as one, with the best rating and route among them. A claim without a
rating comes last and reaches no severity.

A claim that is left out isn't dismissed. It is listed under `not_vetted` with the outcome `not_verified_by_choice`, its
rating and route, and the setting in `left_out_by`. The reports show it as unclear and not verified. One gap counts these
claims by rating and route, and `counts.not_verified_by_choice` has their number. The ones that say the same stay listed as
such.

The table needs the ratings, so the job refuses it when `[vetting]` filters nothing.

#### Claims that the club didn't challenge

Embedded Blue is meant to question every proposition before it is published. If its model refuses or leaves one out, the
proposition goes on all the same. For the claims that are verified, a gap of the verification report gives their number and
their ids. An entry that stands in for a missing answer isn't a challenge, and neither is an answer that only refuses the work.
The verifiers check these claims like all others.

### Severity after vetting

Vetting can change the severity. A finding whose final severity doesn't reach the setting stays an ordinary
finding in every report, but the later stages don't get it. That also holds for an issue that was kept for its
weakness type if its severity after vetting is still below the setting. A finding without a final severity goes on.

## Who reads the stream

| Reader | What it takes from the stream |
| --- | --- |
| Refuter, verifier and judge, the club's challenge and its verification | The issues that go on, before they are vetted |
| Attack chains | Issues whose severity after vetting still reaches the setting and that the gate didn't set aside; two of them need [a link](../operations/inference-security-review.md#which-findings-are-paired) to be composed |
| [`job_source_only_judgment`](../operations/job_source_only_judgment.md) | All, except duplicates, claims outside the scope and coverage gaps |
| [`job_poc_generation`](../operations/job_poc_generation.md) | The review's PoC candidates that are in the stream |
| [`job_remediation_planning`](../operations/job_remediation_planning.md), [`job_remediation_validation`](../operations/job_remediation_validation.md) | Confirmed and supported findings |
| [`job_lean_finding_verification`](../operations/job_lean_finding_verification.md) | Confirmed and supported issues, also those without a finding package |
| [`job_dossier_publication`](../operations/job_dossier_publication.md), [`job_final_publication_gate`](../operations/job_final_publication_gate.md) | The list against which they check what the PoC and remediation jobs delivered |

The SAST review and the club can both find the same issue. It has one `issue_id`, because the id is made from the
content of the claim. `filtered_by_id` gives it once and prefers the finding of the SAST review, so there is one
proof of concept, one plan and one Lean target for it.

A new stage that works on issues must use `filtered_issues` or `filtered_by_id`. It may read the claim ledger for
the content of an issue, but not to choose which issues it works on. Its job consumes `ISSUE_GATE`,
`CLAIM_LEDGER`, `SCORES_AND_FINDINGS` and `INDEPENDENT_CLUB_VERIFICATION`. Every reading job has a test that a
supported issue which was set aside doesn't reach its work list.

All readers use the setting that the review itself ran with. Otherwise two jobs of one run could disagree about
the issues that go on when the setting changes between them.

## What is written

While the lanes run, `IssueGateWriter` appends one row per proposal, in one file per package. `start(scope)`
drops what an earlier try at the same package wrote. Leads without a package share the scope `lead-triage`.

The rows belong to the attempt. A restarted review is a new attempt that runs all its units again, so the gate
decides about every issue again, from the stored model answers, and writes every row there. If an active gate has
no records at all in an attempt, attack chains and publication stop.

When the review is published, `merge_records` joins these rows into the output `issue_gate` of
`job_inference_security_review`. It sorts on disk and holds one issue in memory at a time.

- **`records.jsonl`** has one row per issue, sorted by `issue_id`: lane, package, tools, weaknesses, statement,
  places in the source, `rating`, `reachability`, `outcome`, `marks` and `proposals`. The issues that went on are
  in it too. `locations` are the finder's places. `places` lists every place that was judged, with its function, who named
  it (`from`: `finder`, `rating` or `evidence`), its state, reasons and judgments. `places_note` says why no line of the rating
  was judged, `finder_place_reachable` or `rating_cites_no_line`, and that a range was too long to follow,
  `cited_range_too_long`. Both fields are missing in records that were written before
  they existed, and if no place was judged. The club publishes them in `issue_decisions` too.
- **`summary.json`** has the totals, and `reachability_limits` with what kept reachability from deciding. Reports count
  from this file and read the rows one at a time. `vetted_without_record` lists the supported or confirmed findings
  that the gate has no row for. They enter no attack chain. The later jobs still get them, marked `no_record`, and
  the review has a named gap.

An issue that several packages or lanes proposed goes on if one of its proposals does. The one row then has the
best outcome, and `proposals` lists all of them. Two lanes can give the same claim id to different statements about one place.
A proposal that says something else than the row then also has its own `statement` and `rating`, so a version that was held
stays readable beside the one that went on. If a claim names a lead that was set aside, both are one issue
with the claim's id.

## How it is counted

For each lane (`lead`, `hunt`, `club`), for SAST together (`sast`) and for all (`total`):

```text
in = passed + below_severity + not_scored + set_aside_by_model + no_route_found + missing_fact + file_not_built + file_not_parsed
```

With `not_reachable_is_proof = true`, `not_reachable` takes the place of `no_route_found` and `missing_fact`. With
`allow_files_not_built = true`, there is no `file_not_built`.

An issue that two lanes found counts in the column of each lane, but only once in `sast` and in `total`. So the
columns don't add up to the total.

- `steps.severity` has the number per severity level, the unrated issues and those rated from a CVSS score.
  `usually_critical` counts, for each weakness type, the issues that were set aside although that type is usually
  critical. An issue that went on through another proposal isn't among them, so this is what the rule would have
  kept. `not_scored` is the number of issues held without a score, and `not_scored_by_reported` has them by the severity
  that a tool reported (`not_rated` if none did). Both are absent if all five severities are listed.
- `steps.reachability` has the number per state, the reasons for `unknown` and the questions still open. `held` has the
  held issues by severity for each reason. `missing_facts` counts the missing facts by name. An issue with two of them
  counts twice there. `without_a_function` counts the issues in C and C++ files for which no build has a function:
  `file_not_built`, `no_function_at_the_place` and `path_without_function_or_gap`.
- `marks` counts the marks of the issues that went on. The ones with "a named fact is missing, kept for its weakness type"
  are also in the number for "reachability unknown".
- `lead_scoring` counts all leads that were scored without a package, including those that went on.

The [run metrics](../operations/metrics.md#filter-before-vetting) have the same numbers in the section
`issue_gate`. Every lead that a tool delivered still has exactly one disposition in the review's lead accounting.
For a lead that didn't go on it is `set_aside:` with the outcome, for example `set_aside:below_severity` or
`set_aside:no_route_found`.

## What the reports show

[`job_final_publication_gate`](../operations/job_final_publication_gate.md) writes the view `review-scope.json`
once and binds it. The final report and its candidate layouts show all of it, and the detailed finding report shows
its issue lists. The live report builds the same view from the accepted review, because it is there before the gate.
The view has:

- the totals for SAST leads, SAST hunt, SAST together, the club, and all issues once;
- a list for each group: not vetted, not scored, no input path found (model-judged), no route found (not ruled out), a fact is
  missing, file in no build, file not parsed, severity not rated, rated below the setting but kept for its weakness type, reachable by model judgement,
  reachability unknown, a named fact missing but kept for its weakness type, vetted without a record of the filter, and
  severity after vetting below the setting;
- for each reason to hold an issue, how many are held and how many of them are critical or high;
- how many issues were not vetted although their weakness type is usually critical, by type, for the SAST leads and
  the club;
- how many attack chains the review made. They combine issues that were already vetted, so they have no record of the
  filter and aren't in the totals;
- how many OWASP controls have a result. If there is none, the report says that no control was assessed;
- `findings`: for each finding the place of its issue and, if it has no final rating, the rating it has instead: the
  range after vetting or else the rating of this filter, with its basis.

A list shows the 10 most severe issues of each lane and says how many more are in `records.jsonl`. Each entry has
its id, its score with basis and cited lines, its place, its tools, its weakness type and the reason it is listed. The
name of a weakness type comes from the pinned CWE catalog; `summary.json` keeps the used ones as `weakness_titles`.

The view and the reports contain no text that an analyst or a model wrote about an issue: neither the statement nor a
model's reason for its rating. Both are only in `records.jsonl`, and the reports say so. A view from before this rule
still has them, and the reports leave them out.

The reports show a rating from `findings` next to the finding, with its origin and marked "not final".
`findings.sarif` uses the same rating and, if the finding cites no source lines, the place
([details](../operations/final-report.md#final-report-export-integrity)). A view from before this list doesn't have
it. Those findings then stay without a rating, and the SARIF accounting counts the ones that are left out.

`final-report.json` and `detailed-finding-report.json` don't contain anything from the view. Their formats are fixed,
and they hold only the findings that the gate certified. `findings.sarif` doesn't have the lists either.

### The tracker for critical SAST alerts while the review runs

The review writes the rows of the gate and the first check long before its account of the alerts
(`scores_and_findings/sast-alert-accounting.json`). Until that account exists, the
[tracker for critical SAST alerts](../../src/appsec_review/reporting/_lead_decisions.py) takes them for each lead, the gate's
row before the first check's:

- **Severity.** The worst level of the lead's rating goes before the severity of its rule or tool. A lead rated below high isn't
  listed. `summary.not_listed_rated_lower` counts those that are missing only for that reason. A lead without a rating keeps
  the severity of its rule or tool. An advisory also keeps its own severity, whatever its leads were rated.
- **Passed.** The lead is listed as undetermined and under review (`in_review_queue`), also if its rule is normally left out
  as a style rule.
- **Set aside.** The lead is undetermined. Its stage is the disposition that the final account uses, such as
  `set_aside:below_severity` or `incomplete:first_check_does_not_look_real`, and its rationale gives the recorded reason.
- **Held** (`not_scored`, `file_not_built`, `missing_fact`, `file_not_parsed`, `no_route_found`, or undecided by the first
  check). The lead is undetermined and its rationale starts with "Not vetted".

None of this makes a lead real or not an issue. If a row stands for several leads, the most open one decides what the row says.
The final account, the adjudication and the findings go before these rows. The account has no ratings, so the severity is
then that of the rule or tool again.

Rows of a running attempt count only if the tracker includes work in flight. A last line that is still being written is
skipped. A lead whose row is damaged is listed as not vetted.

## Runs without the filter

A review that finished before the filter existed has no `issue_gate`. Every vetted issue then counts as passed,
and the reader says `not_in_this_run`. The severity after vetting still applies, with the setting of that run. A
run from before the setting vetted all five levels, so nothing changes for it. The same holds for a review that
was published in a degraded state.

If the review has the filter but no record for a vetted issue, that issue goes on. The reports list it as
"vetted without a record of this filter". Attack chains never appear there. They aren't claims, and the claim ledger
keeps them in a part of their own.
