---
title: "Check cards: the minimum a review looks at"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: []
last reconciled: "4dbf1d11413e64e0f1166b9bf6b7faf2a04912a3"
---
# Check cards: the minimum a review looks at

A stakeholder asks "what was checked?". Check cards give an answer that code can prove: for each code
location a card applies to, every item of the card has exactly one recorded outcome. The answer is a
minimum. It is not a statement that the target is free of problems, and it never limits what a reviewer
may look for or report.

**State: library only.** No running job uses it yet. [Where it plugs in](#where-it-plugs-in) names the
places.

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
proof, what has `ruled_out` a problem, its `owner`, and the ASVS `controls` and `cwes` it asks about.

- `owner = "inference"`: a model answers from source.
- `owner = "tool"`: `tool_checks` names the deterministic checks. No model is asked.

Loading fails on an unknown field, fact, CWE, CAPEC, ASVS or tool id, a duplicate id, a CWE with two homes or
none, an item without `problem` or `ruled_out`, an owner that does not fit its fields, and a file whose hash is
not the pinned one. `python -m appsec_review.check_cards pin` renews the hashes after an edit.

Controls are written on the item and are not derived from the CWE. CWE-20 alone is linked to many controls;
deriving would report them all as checked after one question.

## Outcomes

| Outcome | Needs |
| --- | --- |
| `no_problem_found` | cited lines |
| `problem_found` | cited lines |
| `does_not_apply` | reason and cited lines |
| `could_not_tell` | the missing fact |
| `not_checked` | why: `limit`, `budget`, `refusal`, `failure`, `truncated`, `language_unsupported`, `below_minimum_size`, `not_in_sample`, `turned_off`, `no_answer`, `invalid_answer`, `answered_more_than_once`, `tool_result_missing` |

A `problem_found` is a claim. Until the finding that came from it is verified it is counted as **raised, not
confirmed**: never as an issue, and never as an item without a problem.

An item is **unfinished** when it was due, was not left out by a setting or for its language, and has no answer: a
limit, budget, refusal, failure, cut-off or useless reply. That is a named gap. It never holds the report back. The
coverage record lists every such checklist with its reasons, and the view says so before any other table.

## What code enforces

1. **Selection.** `select` compares the facts of each location with the cards. It does not depend on the order of
   its input, and its result names the hash of the card release.
2. **Free reading first.** `build_question` needs the sealed first reading of that location. Without it there is no
   checklist to send. The hash of the reading is part of the question.
3. **One question per location**, with every inference item of every card that applies.
4. **Settling.** `settle` starts from the list of items that were due, never from the answer. An item that is absent
   becomes `not_checked`. An answer that cites nothing, or cites lines that were not shown, becomes
   `could_not_tell`, and what the reviewer claimed is kept beside it. For two answers to one item, a cited problem
   is kept; otherwise the item is `not_checked`.
5. **Counting.** `build_coverage` fails when the outcomes of an item do not add up to its denominator.

A tool item is counted once per component, not once per code location. The protections of a program are one fact;
counting them again at every copy would make the list look larger than the work.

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
| `max_locations`, `max_items` | none, 60 | Hard limits, reported as `limit` |
| `reviewers_without_cards` | `club_outside_in_reviewer` | Role ids that never get a checklist. That reader is always in the list |

A small group is asked in full when one of these reasons holds, and the reasons are recorded:

- a finding or lead of any source at one of its places, or with a weakness of the card in the component;
- a place takes outside input, or is reachable or possibly reachable from it. Unknown reachability counts as a reason;
- the card is `always_ask`: authentication, authorisation, cryptography, secrets, injection, command execution,
  deserialisation, or memory safety on received data. These controls often have fewer than ten places, so a plain
  minimum would drop the important questions and save almost nothing. Integer arithmetic and object lifetime are not
  marked: they apply to every allocation and release, and the reason above keeps the places outside input can reach.

Most of the volume is in large groups such as logging and error handling. There a sample share can be set. The
sample is taken by a hash of card and place, so the same input gives the same places. In a large group a reason keeps
its own place, never the whole group:

- always kept: a place with a finding or lead, one that takes outside input, and one that is reachable or possibly
  reachable from it;
- sampled like the rest: a place whose reachability is only unknown. Those left out say "reachability unknown", and
  the record and the view count them apart. `sample_keeps_unknown` keeps them all instead;
- a finding elsewhere in the component keeps no place here. It does keep a small group;
- an `always_ask` card is asked in full whatever its share, unless `sample_always_ask` allows the sample.

What is left out is in the coverage record as `not_checked`, with the number of places and the value of the setting.
It is never shown as checked or as not applicable. Absence of a tag is not proof that the code is absent: where
tagging, parsing or indexing has a gap for the component, the group says that its count is incomplete. The settings do
not touch the first reading, the reviewers without cards, or tool items, which cost no model call.

## Coverage record

The report lists verified findings only. The coverage record is a separate document. It holds counts and answers, and
never presents an unverified problem as an issue.

`appsec-review/check-coverage/1`, built from recorded answers only. It holds, per card and item, the denominator and
the count of each outcome, split by component; the same counts per OWASP control; how locations were found and the
limits of that; the unfinished checklists; the groups that were too small or sampled, with the setting; the locations, CWEs and controls no card covers; the findings outside any card; and places where the
first reading and a checklist answer disagree. `render` gives the readable view. Both start with the sentence that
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

Line numbers are of commit `4dbf1d114`.

| User | Free reading | Checklist | Notes |
| --- | --- | --- | --- |
| OWASP control assessment | the assessor's `final` answer, checked by `owasp_workbench/assessment.py:323` | one optional follow-up turn after it, built like the request at `assessment.py:681`; locations are the subjects of `obligations.py:576` | A setting turns it on. Without it the items are settled with state `off` and read `not_checked: turned_off`. `mapping.reuse` turns the accepted procedure results into item answers; those items are then not asked |
| Scanner findings and inference review | the discovery cells, `jobs/job_inference_security_review/teams.py:7455` | one cell per location after the last discovery cell and before the slot is released, `teams.py:7482` | Leads that the first check ends (`job.py:767`) get no checklist; their items are `not_checked: limit` |
| Review Club | the two sealed observations, `jobs/job_independent_review_club/manager.py:8576` | one turn between sealing and `manager.py:8640` | Not for a role in `reviewers_without_cards`. See below for the inside-out reader |
| Tool items | | `deterministic_checks`, `jobs/job_post_build_security_assessment/assessment.py:1351` | Once per component |

The inside-out reader is not a free reader today. `manager.py:6668` puts the rows of the ASVS crosswalk into its packet
before it reads, so it starts from a list of weaknesses. The wiring should move those rows behind its first sealed
observation (`manager.py:8576`) and send them with the checklist. Until then its findings outside the cards say less
about what the cards miss than those of the outside-in reader.

One location is asked once per run and card release. The three users share the settled answers by location id, item id
and source hash.

## Nothing is asked twice

`data/reference/check-cards/mapping.toml` names all 47 procedures and all 74 threat templates. Loading fails when one is
missing, so a new procedure needs a decision.

- A procedure lists the items that `satisfied` settles as no problem found, the items that a failure settles as a
  problem found, and the items it touches only in `part`. The two lists differ where a procedure covers several items
  (a failure does not say which one) or only a piece of one. An undecided or uncited result settles nothing.
- A threat template lists the items that answer it together, and in `rest` what no item asks. The threat model works on
  data flows, not on lines, so its question is answered from the items of the places on the flow.

## Controls without a card

`python -m appsec_review.check_cards controls` prints every ASVS control in one of three states. In release
`check-cards-r1` an item asks about 218 of the 345 controls. 77 are only linked to a card through a weakness, so the
card is near the subject but no item asks for the control. 50 have no card:
30 require documentation and 2 are answered by the dependency jobs. For the other 18 the crosswalk links no weakness.
Some of those 18 could be read from code, for example the order of encryption and authentication (V11.3.5), so a
review must name them as not checked by a card.

## Cost

`estimate` gives the numbers for a selection. With the cards of release `check-cards-r1` one item is about 80 to 100
input tokens, and 75 output tokens are assumed for its answer. The fixed part of a question is about 230 input tokens.

| Place | Items | Input tokens | Output tokens |
| --- | --- | --- | --- |
| Format string call | 3 | 480 | 230 |
| File path | 6 | 730 | 450 |
| Buffer copy | 11 | 1,240 | 830 |
| Input entry | 19 | 1,820 | 1,430 |
| Network receive | 29 | 2,760 | 2,180 |
| Remote request handler | 31 | 2,780 | 2,330 |

`max_locations` and `max_items` cap the cost. What a cap leaves out is `not_checked: limit`. The source is already in the
conversation for the follow-up turn; with prompt caching it is read again at the cached price.

## What this does not guarantee

- That an answer is right. The record proves that the question was asked and what was cited.
- That every place was found. Recognition is by name and pattern: macros, generated code, unusual wrappers and
  excluded files can be missed. The denominator is what the recognisers found.
- That a model followed the order of thought. Code guarantees only that the reading was recorded first.
- Design flaws that no single place shows.
- Build pipelines, containers, cloud and deployment files. No card applies to `infra:` tags; their places are listed as
  places without a card.
