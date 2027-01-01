---
title: "Check cards: the minimum a review looks at"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Check cards: the minimum a review looks at

A stakeholder asks "what was checked?". Check cards give an answer that code can prove: for each code
location a card applies to, every item of the card has exactly one recorded outcome. The answer is a
minimum. It is not a statement that the target is free of problems, and it never limits what a reviewer
may look for or report.

**State: in the OWASP control assessment, off by default.** The inference review, the Review Club and the tool items do
not use the cards yet ([T-5318](../TODO.md)). [Where it plugs in](#where-it-plugs-in) names the places, and
[the operations page](../operations/job_owasp_control_assessment.md#check-cards) tells how to turn it on. It has run with
scripted answers only; no model has been asked and no real run was estimated.

## What is reused

| Existing piece | Use here |
| --- | --- |
| Crosswalk `asvs-5.0.0-r2` (177 CWEs, 329 CAPEC patterns, 113 ATT&CK techniques) | The CWEs that must have a card or a reason; the only accepted CAPEC and ASVS ids; ATT&CK ids as report labels |
| `owasp_workbench/obligations.py` procedures (ASVS, one MASVS) | Mapped to items, so an answered question is not asked again |
| `threat-templates.json` (74 templates) | Mapped to items the same way |
| Recognisers `c_*/1` and `python_*/1`, taxonomy tags, graph source and sink classes, interaction kinds, lead CWEs | The facts that decide where a card applies. No new recogniser is added |
| Post-build hardening checks `elf.*` and `pe.*` | The answers to items owned by a tool |
| Personas, roles and task prompts | Unchanged. A card holds questions, not a viewpoint or an authority |

The links in the crosswalk say that a control, a weakness and an attack pattern are related. They hold no
question. The procedures hold questions, but only for 42 controls and mostly for C and C++. The cards fill the
space between them.

## A card

One TOML file per weakness family under `data/reference/check-cards/cards/`. `release.toml` pins the SHA-256
of every file, fixes the card order, names the CWEs without a card with a reason, and names the few CWEs that
are used but are not in the crosswalk (for example out-of-bounds read, CWE-125).

| Field | Meaning |
| --- | --- |
| `id`, `version`, `title`, `intent` | Identity and one sentence about the family |
| `cwes` | The CWEs whose home is this card. A CWE has one home |
| `capecs` | Attack patterns that informed the questions |
| `languages` | Languages the questions fit; `any` for all |
| `applies_to` | Facts, any one of which makes the card apply. A lead with a CWE of the card also does |
| `always_ask` | For high-impact families: the area and the reason why size never matters |
| `notes` | One short hint per language; only the location's language is sent |
| `items` | The ordered questions |

An item has a stable `id`, a `question`, the `facts` to fetch before asking, the `problem` that would be
proof, what has `ruled_out` a problem, its `owner`, and the ASVS `controls` and `cwes` it asks about. Where the source
seldom shows the fact (rights of an account, protection at rest, separated privileges), the item says that the answer
is then `could_not_tell`.

- `owner = "inference"`: a model answers from source.
- `owner = "tool"`: `tool_checks` names the deterministic checks. No model is asked.

Loading fails on an unknown field, fact, CWE, CAPEC, ASVS or tool id, a duplicate id, a CWE with two homes or
none, an item without `problem` or `ruled_out`, an owner that does not fit its fields, and a file whose hash is
not the pinned one. `python -m appsec_review.check_cards pin` renews the hashes after an edit.

Controls are written on the item and are not derived from the CWE. CWE-20 alone is linked to many controls;
deriving would report them all as checked after one question. An item stands to a control in one of two ways:

- `controls`: a correct answer to the items that name the control settles its core requirement.
- `partial`: the item asks a piece of it, and a short text says what is not asked. A control is never both. The record
  counts the two apart.

ASVS adds a stricter demand for level 3 to some controls. Where the items do not ask it, `level3` on the item says what is
missing. In a review of level 3 (`review_level`) the control is then partly asked; at levels 1 and 2 it is asked, and the
view still names the missing part. `partial_cwes` does the same for weaknesses that are wider than the questions: CWE-451
and CWE-668 are asked only in part.

A control counts only at places where it applies. For most controls these are the places of the card. Where a card is
wider than the control, `[control_facts]` in `release.toml` names the facts that make it apply: the control about SQL
does not count at a directory query, although one item asks about both.

## Outcomes

| Outcome | Needs |
| --- | --- |
| `no_problem_found` | cited lines |
| `problem_found` | cited lines |
| `does_not_apply` | reason and cited lines |
| `could_not_tell` | the missing fact |
| `not_checked` | why: `limit`, `budget`, `refusal`, `failure`, `truncated`, `language_unsupported`, `below_minimum_size`, `not_in_sample`, `turned_off`, `set_aside`, `no_answer`, `invalid_answer`, `citation_rejected`, `no_reason_given`, `answered_more_than_once`, `tool_result_missing` |

A `problem_found` is a claim. Until the finding that came from it is verified it is counted as **raised, not
confirmed**: never as an issue, and never as an item without a problem.

An item is **unfinished** when it was due, was not left out by a setting or for its language, and has no answer: a
limit, budget, refusal, failure, cut-off or useless reply. That is a named gap. It never holds the report back. The
coverage record lists every such checklist with its reasons, and the view says so before any other table.

## What code enforces

1. **Selection.** `select` compares the facts of each location with the cards. It does not depend on the order of
   its input, and its result names the hash of the card release.
2. **Free reading first.** `build_questions` needs the first reading of each location. Without it there is no
   checklist to send. The library sees a plain record; that the reading was sealed before is up to the caller, see
   [Where it plugs in](#where-it-plugs-in).
3. **Known readers only.** A reviewer is named by its role id. An id that is not in the repository's roles is an error, so a
   misspelled no-card reader cannot become a card reader.
4. **Questions that fit.** `build_questions` puts places of one reviewer and one language together and splits them so that
   the answer fits the output limit with a margin. See [Batches](#batches).
5. **Settling.** `settle` starts from the items that were due, never from the answer. An item that is absent becomes
   `not_checked`. A row needs a reason and, except for `could_not_tell`, citations. Each citation must name lines that
   were shown, at the place or in a related function that the citation names and that was shown under that name. One
   wrong citation voids the row, and so does [citing most of what was shown](#citing-too-much). A void row is `not_checked`; what the reviewer claimed is kept beside
   it, and a claimed problem is listed for a person. For two answers to one item, a cited problem is kept; otherwise the
   item is `not_checked`. A call that failed, was refused or was off answers nothing, whatever text came with it.
6. **Tool results.** `settle_tools` expects every check of the item for every built file of the component. A missing row is
   `tool_result_missing`, unless another row already shows a problem. Rows of a check that no item uses are ignored and
   counted.
7. **Reuse.** `mapping.reuse` takes a procedure result only where its recogniser found the place, for the same source, and
   when every citation resolves in the source that the procedure was shown. The result credits its own control only. An item that also settles
   another control at the place is asked.
8. **Counting.** Every location has the hash of its source, and every built file its own. `build_coverage` refuses an answer
   from another card release or another source, an answer to an item that was left out, a tool answer to a reviewer's
   item or the reverse, and an outcome without its citation or tool row. It fails when the outcomes of an item do not
   add up to its denominator.
9. **Receipts.** `build_coverage` checks citations and tool answers again and does not trust the answer object. The caller
   passes `shown`, the source that each place's calls showed, and `tool_rows`, the accepted tool result. A cited answer that
   does not resolve in `shown` is refused, and so is a tool answer that differs from what the rows give. Without the
   receipt such answers are refused as well. The library cannot tell whether a receipt is genuine: the job must take it
   from its sealed files.

### Citing too much

A row that cites nearly everything points at nothing. The citations of one row together may not hold a whole piece of
shown source of more than one line. In a piece longer than `cited_share_above` lines (20) they may not hold more than
`max_cited_share` of it (half). A citation counts for the longest shown piece it lies in. The rule does not apply to reused
results, whose own resolver has already accepted them.

A tool item is counted once per component, not once per code location. The protections of a program are one fact;
counting them again at every copy would make the list look larger than the work.

## Batches

One question holds one or more places. Each item is written once, then each place `P1`, `P2`, ... with the items due
there. The answer has one row per item and place, and one `anything_else` row per place:

```json
{"schema": "appsec-review/check-answers/2",
 "items": [{"place": "P1", "item": "received-sizes.destination-size", "outcome": "no_problem_found",
            "citations": [{"path": "net/read.cpp", "lines": [41, 43]}], "reason": "..."}],
 "anything_else": [{"place": "P1", "concerns": []}]}
```

`BatchLimits` holds the output and input limit, the share of the output limit that stays free (25%) and the most places. With
the committed 6,000 output tokens one question has room for 50 rows. This is the normal case and not an exception: an
OWASP batch of average size has about 150 items at its places, so its checklist takes three or four questions. A place that
fits goes whole into one question. A larger one is divided over several, and each then asks "anything else" again.

A row that names no place of the question is kept as unmatched and never counted. Completeness holds per question: of a
cut-off answer that can still be read, the rows that arrived count and the rest is `not_checked: truncated`. When it
cannot be read, every item of that question is.

## How much is asked

A question about something the target hardly has is noise unless there is a reason for it. `Settings` holds the
values. The size of a group is the number of distinct physical places (path and lines) of one card in one
component. The tag cloud's `display_count` is not used: it counts sites, flows, subjects or components depending on
the node. `locations_from_tags` reads the places from the tag assignments.

| Setting | Default | Effect |
| --- | --- | --- |
| `min_places_per_component` | 3 | A card with fewer places in a component is not asked there, unless a reason holds |
| `min_places` | 1 | The same for the whole target |
| `sample_share` | none | Per card: the share of places asked in a large group |
| `sample_above` | 50 | A group is large above this number of places |
| `sample_keeps_unknown` | false | Keep every place of a large group whose reachability is unknown |
| `sample_always_ask` | false | Let `sample_share` apply to `always_ask` cards as well |
| `max_locations`, `max_items` | none, 80 | Hard limits, reported as `limit`. See below for the order |
| `max_cited_share`, `cited_share_above` | 0.5, 20 | [Citing too much](#citing-too-much) |
| `review_level` | 2 | The ASVS level; 3 turns some asked controls into partly asked ones |
| `reviewers_without_cards` | `club_outside_in_reviewer` | Role ids that never get a checklist. That reader is always in the list |

In a small group only the places that have a reason are asked. The reasons are recorded:

- a finding or lead of any source at the place. One with a weakness of the card anywhere in the component is a reason for
  every place of the small group;
- the place takes outside input, or is reachable or possibly reachable from it. The facts in `OUTSIDE_FACTS` (entry points,
  network, message, upload and local receive) count as taking outside input, whatever the reachability analysis knows.
  `NOT_OUTSIDE_FACTS` lists the other network tags of the catalog, each with its reason. A test fails when the catalog gets
  a network tag that is in neither. Unknown reachability counts as a reason;
- the card is `always_ask`: authentication, authorisation, cryptography, secrets, injection, command execution,
  deserialisation, or memory safety on received data. These controls often have fewer than ten places, so a plain
  minimum would drop the important questions and save almost nothing. Integer arithmetic and object lifetime are not
  marked: they apply to every allocation and release, and the reason above keeps the places outside input can reach.

**The minimum rarely acts by default.** Without an analysis of reachability every place is `unknown`, and that is a
reason. The minimum leaves out only places that are known not to be reachable from outside input.

A limit on places is shared out by `limited`. The count is of source, so source that several components own counts once.
A place whose items all have an answer already counts not at all. The order:

1. Every open control gets its minimum of places (`places_per_control`, 3), in each component that needs it. A control is
   open when the component is assessed for it and none of its questions has an answer. The control with the fewest places
   is served next, so a large component does not push a small one out. A place counts for every control it serves.
2. The other places with a reason that serve an open control: a verified finding, outside input or another reason.
3. The other places that serve an open control.
4. Places that only serve controls with an answer, or items without a control, those with a reason first.

In steps 2 to 4 the components share by size: one with twice as many places of that step gets twice as many. So in step 2
the exposure of a component decides, and after that its size. What it got in earlier steps counts. A place counts for every
component that owns its source, so several programs built from the same source do not get several shares. Within a
component the open controls take turns.

For one control, a place with a verified finding comes first, then one with another reason, then the places of an
`always_ask` card, then unknown reachability, then the rest. Between controls with the same number of places the list
`priority` in `release.toml` decides. It names controls that have no other question and matter most where a program is
reached from outside. It knows nothing about the target. When the limit is smaller than step 1 needs, some controls get fewer places
or none. The record names them.

A finding is matched by its path, whatever the spelling of separators, `./` or case. One without lines concerns the
whole file. One without a component counts for the components that own a place in its file. When there is none, it counts for
nothing and the record lists it as a finding without a place. Places in a language the card does not cover belong neither to the size nor to the sample; they are listed
as `not_checked: language_unsupported`.

Most of the volume is in large groups such as logging and error handling. There a sample share can be set. The
sample is decided for each place on its own, by a hash of card, file and `anchor` that does not contain line numbers.
`locations_from_tags` takes the anchor from the evidence, or from the function around the place when the caller passes the
functions of the file. Places with the same anchor get a number in line order. So new code earlier in the file does not
change the sample; a new place in the same function can change it only for the later places of that function. **Without
a function name** the anchor is empty, and a place added earlier in the file can change the sample there. The share is met
only roughly; at least one place is always kept. In a large group a reason keeps its own place, never the whole group:

- always kept: a place with a finding or lead, one that takes outside input, and one that is reachable or possibly
  reachable from it;
- sampled like the rest: a place whose reachability is only unknown. Those left out say "reachability unknown", and
  the record and the view count them apart. `sample_keeps_unknown` keeps them all instead;
- a finding elsewhere in the component keeps no place here, unlike in a small group;
- an `always_ask` card is asked in full whatever its share, unless `sample_always_ask` allows the sample.

What is left out is in the coverage record as `not_checked`, with the number of places and the value of the setting.
It is never shown as checked or as not applicable. Absence of a tag is not proof that the code is absent: where
tagging, parsing or indexing has a gap for the component, the group says that its count is incomplete. The settings do
not touch the first reading, the reviewers without cards, or tool items, which cost no model call.

## Coverage record

The report lists verified findings only. The coverage record is a separate document. It holds counts and answers, and
never presents an unverified problem as an issue.

`appsec-review/check-coverage/3`, built from recorded answers only. It holds, per card and item, the denominator and
the count of each outcome, split by component; the same counts per OWASP control, with the partly asked controls in a
table of their own; how locations were found and the limits of that; the unfinished checklists; the answers that could not
be used; the groups that were too small or sampled, with the setting; the locations, CWEs and controls no card covers; the
controls that have a question but no place; the places and items that a limit left out, per component and card; what level 3
asks beyond the items; the findings outside any card or without a
place; the tool rows no item uses; and places where a finding and a checklist answer
disagree. A finding counts as covered only when an item that names its weakness has an answer at its place. A card for the
weakness, or an answered item about something else, is not enough. Where a reused result answered an item for one control, the others show `answered_for_another_control`. `render` gives the readable view. Both start with the sentence that
this is a minimum and not a proof of absence.

## Not narrowing the review

- The reviewer records what it finds before it sees a card.
- Every checklist question also asks for anything else. An absent reply to that is counted.
- The outside-in reader of the Review Club never sees a card, and `reviewers_without_cards` can name more. Code refuses
  to build a checklist for them. Their findings are marked, so their share outside the cards can be
  compared with that of reviewers who did.
- A finding outside every card is an ordinary finding and is counted. It is the measure of what the cards miss.
- A card answer changes no priority and removes nothing. `no_problem_found` at the place of a finding is reported as
  a disagreement for a person or a later reviewer. Nothing here writes to findings.

## Where it plugs in

Line numbers are of commit `a840e1eb6`.

The first row is built, but not as the follow-up turn it describes; see
[the OWASP control assessment](#the-owasp-control-assessment). The other rows are plans.

| User | Free reading | Checklist | Notes |
| --- | --- | --- | --- |
| OWASP control assessment | the assessor's `final` answer, checked by `validate_final`, `owasp_workbench/assessment.py:329` | one optional follow-up after it, built like the request in `_request`, `assessment.py:607`; locations are the subjects of `obligations.py:576` | A setting turns it on. Without it the items are settled with state `off` and read `not_checked: turned_off`. `mapping.reuse` turns procedure results into item answers, with the citations accepted at `assessment.py:2486-2556` and the source each subject was shown |
| Scanner findings and inference review | the discovery cells, `jobs/job_inference_security_review/teams.py:7455` | questions for the locations after the last discovery cell and before the slot is released, `teams.py:7482` | Leads that the first check ends (`job.py:767`) get no checklist; their items are `not_checked: limit` |
| Review Club | the two sealed observations, `jobs/job_independent_review_club/manager.py:8576` | between sealing and `manager.py:8640` | Not for a role in `reviewers_without_cards`. See below for the inside-out reader |
| Tool items | | `deterministic_checks`, `jobs/job_post_build_security_assessment/assessment.py:1351` | Once per component. The list of built files comes from the job's artifacts, not from its result rows; the accepted rows also go to `build_coverage` as `tool_rows` |

Three requirements for the wiring:

1. **Refused and set-aside questions stay so.** A question that every model refused (`assessment.py:121`, `:809`) is not sent
   again inside a checklist: its items are `not_checked: refusal`. A question that the first pass set aside
   (`first_pass.py:222`) was not assessed: it is no result for `reuse`, and its items are `not_checked: set_aside`, never
   `does_not_apply`. An item that also asks for another control at the place is still asked.
2. **A failed checklist changes nothing that was accepted.** The `final` answer, or the sealed observation, is stored before
   the checklist is sent. A refusal, an error or a cut-off afterwards settles the items and nothing else.
3. **"Read first" is proved by a sealed receipt.** `FirstReading` is a plain record and can be made up by a caller. The job
   seals the reading, makes the record from the sealed file and stores the receipt with the question; an acceptance check
   compares the two.

The inside-out reader is not a free reader today. `manager.py:6668` puts the rows of the ASVS crosswalk into its packet
before it reads, so it starts from a list of weaknesses. The wiring should move those rows behind its first sealed
observation (`manager.py:8576`) and send them with the checklist. Until then its findings outside the cards say less
about what the cards miss than those of the outside-in reader.

One location is asked once per run and card release. The three users share the settled answers by location id, item id
and source hash.

### The OWASP control assessment

A follow-up at the places of the existing questions is not enough. Most controls that only a card asks about have no
recogniser or no reviewed question, so the assessment has no place of its own for them. The job therefore plans from places
and not from questions. A place is a function with the recogniser hits, tags and graph facts of the indexes. No new
recogniser is added.

| Place | First reading | Then |
| --- | --- | --- |
| The assessor answered a question there | Its stored `final` answers | The checklist |
| No answered question there | One free reading, several places in a call, without any word of a card | The checklist |

- The checklist is a request of its own and not a further turn. Places of different batches with the same cards then share
  one request, and the long conversation isn't read again. It repeats the source and what was recorded at the place.
- The questions are grouped per place and card, never one per control and place.
- Source that several components own is read and asked once, because no request names a component. The questions are
  those that any owner still needs. The answer is recorded for each owner, and the controls of each are settled from it.
  An answer that the assessment gave one owner stays with that owner. A problem becomes one claim per owner, and the
  second reviewer checks each in its own component.
- `check_cards.max_places` is the limit on places, `min_places_per_control` the minimum for an open control. The order is
  under [How much is asked](#how-much-is-asked).
- All of it happens in the existing `verification` step, after the assessor's answers are stored and before the second
  reviewer's results are joined. No step is added.
- A `problem_found` answer becomes a failed question of one of its controls and goes to the second reviewer. Only what it
  confirms fails the control. The rest is listed as raised and not verified.
- `no_problem_found` never makes a control satisfied. The control stays `not_assessed`, and the coverage record tells
  what was asked.

## Nothing is asked twice

`data/reference/check-cards/mapping.toml` names all 47 procedures and all 74 threat templates. Loading fails when one is
missing, so a new procedure needs a decision.

- A procedure lists the items that `satisfied` settles as no problem found, the items that a failure settles as a
  problem found, and the items it touches only in `part`. The two lists differ where a procedure covers several items
  (a failure does not say which one) or only a piece of one. An undecided or uncited result settles nothing.
- A threat template lists the items that answer it together, and in `rest` what no item asks. The threat model works on
  data flows, not on lines, so its question is answered from the items of the places on the flow.

## Controls without a card

`python -m appsec_review.check_cards controls` prints every ASVS control in one of four states. In release
`check-cards-r1`, of the 345 controls:

| State | Controls | Meaning |
| --- | --- | --- |
| asked | 219 | the items ask the core requirement |
| partly asked | 22 | an item asks a piece; the list says what is missing |
| linked | 68 | a card is near the subject through a weakness, but no item asks for the control |
| none | 36 | no card |

This is for levels 1 and 2. With `--level 3`, 214 are asked and 27 partly.

Of the 36, 30 require documentation, 2 are answered by the dependency jobs, and code cannot honestly answer the other 4:

- V3.7.5 compares behaviour with a document, V6.4.5 is about reminders that people send, and V11.1.3 is about how the
  project searches for its own cryptography.
- V16.2.4 asks whether the log processor in use can read the logs. The processor is outside the code, and the question
  would be repeated at every log call, the largest group of all.

The 5 controls of level 1 among the 36 are V2.1.1, V6.1.1, V8.1.1 and V15.1.1 (documentation) and V15.2.1 (dependency
jobs).

"Asked" means the core. For five controls no item asks the stricter demand of level 3: fresh values per response in a
content policy (V3.4.3), a hardware factor (V6.3.3), refresh tokens bound to a key of the client (V10.4.5), a
hardware store for keys (V13.3.1), and logging every decision and every access to private data (V16.3.2). The view names
them, and at level 3 they are partly asked.

## Cost

`estimate` gives the numbers for a selection. It counts 89 output tokens for each row of an answer, "anything else"
included, and the source of each place that is read again with the checklist. What it leaves out:

- **reasoning tokens and a second reviewer**, unless the caller passes them. `reasoning_tokens` is then `None` in the
  result and not zero;
- **retries**: a call that is repeated after an error, a refusal or a cut-off is paid again;
- **rows longer than 89 tokens**: 89 is an average. Long reasons and several citations cost more, and the free margin of the
  output limit is there for them.

For a finished run, two commands read the sealed results of its OWASP assessment. They call no model and write nothing:

```console
python -m appsec_review.check_cards estimate runs/<run-id> --max-places 500
python -m appsec_review.check_cards compare runs/<without> runs/<with> --judged judged.json
```

`estimate` plans with the code the job uses. Per component it gives places, calls, questions and tokens, the controls
without an answered question that the cards would ask, and those that stay unasked because the limit left them out, no place
was found or no card has a question. It also gives the places and questions that the limit leaves out per card. Source that
several components own is in the numbers of each of them but once in the total. The source of the run must still be readable.
Whether outside input reaches a place is not worked out, so the job may choose other places than the estimate. Reasoning tokens, retries and the review of raised problems
are not in it.

`compare` takes an attempt without the cards and one with them on the same source, from two runs or from one run that was
restarted with the setting on. It gives the failed controls that only one of them has, the problems confirmed, refuted and
not decided, and calls and tokens. A restarted run uses its paid answers again, so there the second cost is only what the
cards add. No run can say whether a problem is real. `judged.json` holds that decision of a person
(`{"<component> <control>": "real"}` or `"false_alarm"`); without it a problem counts as `not_judged`. Both commands
have `--json`.

The cost of the settings can be reproduced:

```console
python -m appsec_review.check_cards settings places.json --source-tokens 800
```

`places.json` holds `{"places": [...]}` with the fields of `Location`, or counted places per fact:

```json
{"components": 17, "counts": {"recognizer:c_log_sink/1": 500, "recognizer:c_sql_execution/1": 10}}
```

The command prints the items asked and skipped and the tokens for: ask everything, a minimum of 3, 5, 10 and 20 places, and
a share of 50%, 20% and 10%. `--only recognizer:c_log_sink/1` prints them for the places with that fact. For counted places
the spread over components (a few hold most) and the reachability (`reach`, a weight per state) are assumptions, averaged
over `seeds` runs.

One place asked alone, without the source that is read again. About 230 input tokens are the fixed rules. The last column is
the least that is left when every OWASP procedure at the place was satisfied and `mapping.reuse` settled its items.

| Place | Items | Input tokens | Output tokens | Least after reuse: items, input, output |
| --- | --- | --- | --- | --- |
| Format string call | 3 | 590 | 360 | 2, 490, 270 |
| Log call | 5 | 770 | 530 | 2, 480, 270 |
| File path | 6 | 840 | 620 | 5, 740, 530 |
| SQL call | 6 | 860 | 620 | 4, 650, 450 |
| Error path | 7 | 900 | 710 | 4, 670, 450 |
| Memory release | 9 | 1,260 | 890 | 7, 1,080, 710 |
| Buffer copy | 11 | 1,390 | 1,070 | 10, 1,290, 980 |
| Allocation size | 12 | 1,420 | 1,160 | 12, 1,420, 1,160 |
| Session state | 13 | 1,340 | 1,250 | 12, 1,250, 1,160 |
| Input entry | 19 | 2,080 | 1,780 | 18, 1,990, 1,690 |
| Cryptography | 29 | 2,890 | 2,670 | 25, 2,580, 2,310 |
| Network receive | 31 | 3,290 | 2,850 | no procedure |
| Remote request handler | 34 | 3,470 | 3,120 | 32, 3,280, 2,940 |
| Login check | 46 | 4,130 | 4,180 | 44, 3,970, 4,010 |

Places of one kind in one question share the text of the items, so in a large target the text is about 50 input tokens per
item. The source is the larger part of the input. In a follow-up turn it is already in the conversation and is read again at
the cached price; the whole conversation is then read again for every question, which can be more than the source of its
places. Without the follow-up the cost is zero and every item reads `not_checked: turned_off`.

`max_locations` and `max_items` cap the cost. What a cap leaves out is `not_checked: limit`. In the OWASP job the first is
the setting `check_cards.max_places`.

## What this does not guarantee

- That an answer is right. The record proves that the question was asked and what was cited.
- That a citation supports the answer. Code checks where it points, not what it means.
- That a receipt is genuine. The library checks answers against the receipt it is given.
- That every place was found. Recognition is by name and pattern: macros, generated code, unusual wrappers and
  excluded files can be missed. The denominator is what the recognisers found.
- Some kinds of place have no fact of their own: signal handlers, calls that change page protection, mail, cache servers and
  media packets. Their items are asked only where another fact of the card holds, for example the item on signal handlers
  at places marked for concurrency. A control without a place is listed as such.
- That a wide weakness is asked in full width. CWE-345 and 672 are classes; the items ask the forms that their cards name.
  CWE-451 and 668 are marked as asked only in part.
- That the wording has no influence. More than half of the questions are phrased so that "yes" means no problem. The
  answer is an outcome and not yes or no, and each item shows what proves a problem beside what rules it out.
- That a model followed the order of thought. Code guarantees only that the reading was recorded first.
- Design flaws that no single place shows.
- Build pipelines, containers, cloud and deployment files. No card applies to `infra:` tags; their places are listed as
  places without a card.
