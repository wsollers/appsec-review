---
title: "Test targets: where to get the repositories"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Test targets: where to get the repositories

Reviews and the acceptance tests run against target repositories that are **not** part of this
repository. `targets/` is ignored by Git, so a target never enters this repository.

The table records fixture specifications and prior provenance, not a fresh inspection of this
host's checkouts, remote tags or tool performance. A walk still verifies its exact source,
prerequisites and confirmed expected-gap list under the [charter](../processes/walk-charter.md);
documentation reconciliation does not read an answer key or establish target acceptance.

| Target | Where it comes from | Where it goes | Used by |
| --- | --- | --- | --- |
| Acceptance target `appsec-multi-vuln` | <https://github.com/wsollers/appsec-multi-vuln> | `targets/appsec-multi-vuln` | Dagster default (`APPSEC_REVIEW_TARGET`), target-reading tests |
| Evaluator guide `appsec-multi-vuln-guide` (answer key, defect inventory) | the same owner's `appsec-multi-vuln-guide` repository | **outside** this repository; point `APPSEC_EVALUATOR_GUIDE` at it | Evaluation only |
| **First-run acceptance target (T-057):** `appsec-multi-vuln` at tag `appsec-multi-vuln-c094-v1` = `bd69bfe83fec…` (`projects/native/case-094`) | the same remote; the tag is on `main`'s ancestry, and `main`'s tip (`42284599…` on 2026-11-08) carries a byte-identical `projects/native/case-094` | `targets/appsec-multi-vuln-c094`, checked out **at the tag** (the answer key names that commit), so the pinned default target does not move | T-057 first run, `stepwise.py system --tag appsec-multi-vuln-c094-v1`, detector scoring with negative controls |
| Public C corpus CASTLE-C250, blind tag `castle-c250-v1` | prepared from <https://github.com/CASTLE-Benchmark/CASTLE-Benchmark> at the commit in [`../../data/reference/castle/castle-c250.lock.json`](../../data/reference/castle/castle-c250.lock.json) by `python -m appsec_review.acceptance.castle prepare` | `targets/castle-c250` | Detector-scoring regression against the paper's numbers |
| Build-topology fixture monorepo | committed at [`../../test/topology/monorepo/`](../../test/topology/monorepo/README.md) (46 small text files, byte-pinned by `MANIFEST.json`); copied out by `python -m appsec_review.acceptance.topology prepare --into targets/topology-monorepo` | `targets/topology-monorepo` | `tests/test_topology_fixture.py` (fast, no Docker) and live `appsec-review start --target targets/topology-monorepo`, scored with `... topology score --run <run>` against `test/topology/monorepo.expectations.json` ([task](../tasks/2026-11-07-topology-fixture-monorepo.md)) |
| Freeciv at `b1b0768bfaca9b2fae68f9466defe1e80636e9fa` (whole repository; the parent of the fix for CVE-2026-90556, so that defect and CVE-2026-90557 are both present) | <https://github.com/freeciv/freeciv> | `targets/freeciv` | Job-by-job walk on a real game codebase; answers belong in the private `appsec-review-answers` repository, not here |
| Smoke target `appsec-review-smoke-cpp` (C/C++), tag `v2.0.0` = `c59efefeaca8…` (supersedes `v1.0.0` = `bededb650d0c…`) | <https://github.com/wsollers/appsec-review-smoke-cpp> | `targets/appsec-review-smoke-cpp`, checked out at the tag | Attribution walks (T-134); 20-file / 1,579-SLOC blind C/C++ smoke v2.0.0 (`PLANTED.md` and `tools/` removed; 42 items across `21 TP-C`, `3 TP-D`, `6 FX-C`, `1 FX-D`, `11 FP`), build profile `native`, planted advisory zlib 1.2.11 (CVE-2018-25032), vendored |
| Smoke target `appsec-review-smoke-java` (Java), tag `v1.0.0` = `3219d1700d69…` | <https://github.com/wsollers/appsec-review-smoke-java> | `targets/appsec-review-smoke-java`, checked out at the tag | Attribution walks (T-134); one build unit, build profile `java`, planted advisory log4j-core 2.14.1 (CVE-2021-44228) |
| Smoke target `appsec-review-smoke-javascript` (JavaScript/TypeScript), tag `v1.0.0` = `84e3c01a2b31…` | <https://github.com/wsollers/appsec-review-smoke-javascript> | `targets/appsec-review-smoke-javascript`, checked out at the tag | Attribution walks (T-134); one build unit, build profile `node`, planted advisory lodash 4.17.15 (CVE-2020-8203) |
| Smoke target `appsec-review-smoke-python` (Python), tag `v1.0.0` = `0821c008da6e…` | <https://github.com/wsollers/appsec-review-smoke-python> | `targets/appsec-review-smoke-python`, checked out at the tag | Attribution walks (T-134); one build unit, build profile `python`, planted advisory urllib3 1.24 (CVE-2018-25091) |
| Smoke target `appsec-review-smoke-ruby` (Ruby), tag `v1.0.0` = `c82179dbe7a7…` | <https://github.com/wsollers/appsec-review-smoke-ruby> | `targets/appsec-review-smoke-ruby`, checked out at the tag | Attribution walks (T-134); one build unit, build profile `none (no Ruby profile or image; T-139)`, planted advisory rack 2.0.0 (CVE-2018-16471) |
| Smoke target `appsec-review-smoke-go` (Go), tag `v1.0.0` = `5f83d5062052…` | <https://github.com/wsollers/appsec-review-smoke-go> | `targets/appsec-review-smoke-go`, checked out at the tag | Attribution walks (T-134); one build unit, build profile `go`, planted advisory golang.org/x/text v0.3.0 (GO-2020-0015) |
| Smoke target `appsec-review-smoke-csharp` (C#), tag `v1.0.0` = `887af65120b0…` | <https://github.com/wsollers/appsec-review-smoke-csharp> | `targets/appsec-review-smoke-csharp`, checked out at the tag | Attribution walks (T-134); one build unit, build profile `dotnet`, planted advisory Newtonsoft.Json 12.0.1 (CVE-2024-21907) |
| Smoke target `appsec-review-smoke-rust` (Rust), tag `v1.0.0` = `6a11cc967702…` | <https://github.com/wsollers/appsec-review-smoke-rust> | `targets/appsec-review-smoke-rust`, checked out at the tag | Attribution walks (T-134); one build unit, build profile `rust`, planted advisory time 0.1.43 (RUSTSEC-2020-0071) |
| Smoke target `appsec-review-smoke-php` (PHP), tag `v1.0.0` = `ef0c942de7d2…` | <https://github.com/wsollers/appsec-review-smoke-php> | `targets/appsec-review-smoke-php`, checked out at the tag | Attribution walks (T-134); one build unit, build profile `php`, planted advisory guzzlehttp/guzzle 7.4.0 (CVE-2022-29248); substituted for monolog 1.23.0, which has no OSV record |
| Smoke answer key `appsec-review-smoke-guide` (per-language `answer-key.json`, fixture facts, verification reports) | <https://github.com/wsollers/appsec-review-smoke-guide> | **outside** this repository, a sibling of the checkout | Evaluation only |
| Any other target | its own remote | `targets/<name>`, passed with `--target` or `APPSEC_REVIEW_TARGET` | Ad hoc reviews |

```bash
git clone https://github.com/wsollers/appsec-multi-vuln.git targets/appsec-multi-vuln
git -C targets/appsec-multi-vuln checkout 29943842cc0c6a8ed5171417b0bccf5c6769f4ef   # the pinned commit
# First-run acceptance target: the case-094 tag, in its own checkout.
git clone https://github.com/wsollers/appsec-multi-vuln.git targets/appsec-multi-vuln-c094
git -C targets/appsec-multi-vuln-c094 checkout appsec-multi-vuln-c094-v1              # bd69bfe83fec…
```

```bash
# Freeciv, pinned to the pre-fix commit (detached).
git clone https://github.com/freeciv/freeciv.git targets/freeciv
git -C targets/freeciv checkout --detach b1b0768bfaca9b2fae68f9466defe1e80636e9fa
git -C targets/freeciv rev-parse 75ecde3e86ddf2fe775768450e9a290a4f4d4387^   # prints the pinned commit
```

```powershell
git clone https://github.com/wsollers/appsec-multi-vuln.git targets\appsec-multi-vuln
```

```bash
# Smoke targets (T-134): nine single-build-unit repositories, each checked out at its v1.0.0 tag (detached).
for lang in cpp java javascript python ruby go csharp rust php; do
  git clone https://github.com/wsollers/appsec-review-smoke-$lang.git targets/appsec-review-smoke-$lang
  git -C targets/appsec-review-smoke-$lang checkout --detach v1.0.0
done
# The smoke answer key goes beside the checkout, never under targets/ or anywhere a review can see it.
git clone https://github.com/wsollers/appsec-review-smoke-guide.git ../appsec-review-smoke-guide
```

```powershell
foreach ($lang in "cpp","java","javascript","python","ruby","go","csharp","rust","php") {
  git clone https://github.com/wsollers/appsec-review-smoke-$lang.git targets\appsec-review-smoke-$lang
  git -C targets\appsec-review-smoke-$lang checkout --detach v1.0.0
}
git clone https://github.com/wsollers/appsec-review-smoke-guide.git ..\appsec-review-smoke-guide
```

- **Smoke tier.** Each `appsec-review-smoke-<language>` target is one build unit of under four hundred
  own lines, started from the matching synthetic code-graph fixture under
  `tests/fixtures/graph/codeql_export/` (kept byte-identical, so the fixture's `expected-facts.json`
  line numbers hold) and built offline in its pinned build image as user 10001 in under twenty
  seconds. Each plants a labelled inventory (`PLANTED.md` in the target; the key is the guide): code
  true positives with a source-to-sink path, three vulnerable dependencies visible to Syft from the
  lockfile (C/C++: vendored, visible only through version strings), two code items and one
  dependency fixed in history, at least four false positives that a mounted Semgrep rule reports and
  an exportable fact refutes (Ruby and Rust have no mounted rules, so theirs are recorded as
  unflagged), one function above cyclomatic 15 in the highest-churn file, and a scripted, backdated
  history of at least thirty commits (fix commits naming the CWE, a dependency upgrade, a rename, a
  revert and reapply, `SECURITY.md` and `CHANGELOG.md`) reproducible from the target's own
  `tools/make-history.sh`. A failure anywhere on a smoke target is a defect of the pipeline, not of
  the target, and whether the planted false positives are squelched is the measure the tier exists
  for. The tier proves nothing about recall or scale; Freeciv and `appsec-multi-vuln` keep that role.
  Known limits are in each `answer-key.json` under `expected_gaps`: no Ruby build image (T-139),
  `mvn -o` fails in the Java image for lack of Maven plugins, Python is not scored by the
  complexity pass, and vendored C libraries are invisible to Syft, Grype and OSV-Scanner.
- The pinned target and guide commits are in
  [`../reviews/native-evaluator-guide.lock.json`](../reviews/native-evaluator-guide.lock.json). Move the
  target only between runs, never while a run or a test suite reads it.
- The target is blind. `tests/test_blind_target_isolation.py` fails if its paths or prose name a
  weakness. Never clone the evaluator guide under `targets/` or anywhere a review can see it.
- `cpp-multivuln-v1` (`test/acceptance/cpp-multivuln-v1/`) is **historical**: its corpus was a separate
  local repository, `targets/cpp-multivuln` at commit `9acaa34035af…`, which is not in
  `appsec-multi-vuln`'s history and is not on GitHub (its key names `src/packet.cpp`, `src/session.cpp`
  … that exist in no `appsec-multi-vuln` commit). The six provenance records accepted against it on
  2026-10-19/20 stand for that corpus; it is not the T-057 target and `stepwise.py accept --tag
  cpp-multivuln-v1` cannot run against `appsec-multi-vuln`.
- Case-094's answers (seven defects and seven paired negative controls) are recorded only in the evaluator
  guide's `case-094` inventory records and `controls`; the corpus carries no hint of which code is which.
  Its scoring key is `test/acceptance/appsec-multi-vuln-c094-v1/expectations.toml`, pinned to the corpus
  and guide commits it was derived from. It has no baselines until a live acceptance is accepted.
- CASTLE-C250 is prepared into a blind git repository outside this checkout (renamed files, comments
  blanked with line numbers kept, one reproducible commit) and then cloned into `targets/`. Its key,
  `test/acceptance/castle-c250-v1/expectations.toml`, is derived from upstream metadata and never placed in
  the target. Steps: [`acceptance-funnel.md`](acceptance-funnel.md#manual-validation-user-owned).
- On a new host, prepare the selected target before its review. Compose mounts `targets/`
  writable for acquisition; this is not a claim that managed builds rewrite the accepted
  checkout. Build-workspace custody is described in
  [acquisition and build](../architecture/target-acquisition-and-build.md).

The full download steps are in the README section "Download the acceptance target".

## Smoke runs

`PLANTED.md` is explicitly excluded by the global path policy. It remains part of the immutable
target fingerprint but is not cataloged as review content; the target checkout is not edited.
Verify the run's frozen exclusions and actual worker-input delivery before claiming evaluator
isolation, and keep answer keys outside the target. This filename exclusion is not a general
answer-key detector; remaining verification is tracked by [T-5269](../TODO.md).

A smoke review runs the checked-in `dev` profile (Haiku primary workers, Sonnet inference
verifier and hunt planner) with the smoke capacity
overlay, which is the only checked-in setting that differs from an ordinary dev run:

```bash
scripts/review-start.sh --target appsec-review-smoke-cpp --overlay smoke-capacity-overlay.toml
```

[`test/acceptance/smoke-capacity-overlay.toml`](../../test/acceptance/smoke-capacity-overlay.toml)
sets 8 review teams (dev: 3), the `inference_teams` pool at 2, and prod's four I/O slots and scanner
pool of 4. An overlay is capacity only ([inference security review](inference-security-review.md#capacity-and-local-runs)):
it cannot change the models, the package partitioning or the job budgets, so a smoke run keeps the dev
job budget of 6,000,000 output tokens and 200 team packages. On the cpp smoke the hunt lane declares
about 500 packages and the budget is exhausted after roughly 1,700 model turns; the cells that follow
record budget gaps and the handoff is `DEGRADED`, which is expected under `dev`. Capacity is excluded
from cell fingerprints, so a run under the overlay reuses the cells of a run under `--overlay none`.

Those numbers were measured on run `2026-11-14-0003` before source dispositions (T-165) and the
stylistic lead filter (T-167). Each smoke target vendors its third-party libraries under `third_party/`
(the cpp target: zlib, bzip2, lz4 and cJSON, 185 files), which the default
`[jobs.job_inference_security_review.settings.source_dispositions]` globs classify as `vendored`: the
scanners, indexes and the dependency inventory still cover those files, but their leads are recorded as
`not_admitted` with reason `vendored`, no review unit or hunt package names them, and cppcheck `style`
rows in the target's own code are recorded as `stylistic`. The package manifest's `counts.dispositions`
shows the file and lead counts per disposition; compare them with the answer key's planted findings,
which all live in first-party code. The first smoke run under these settings decides whether the `dev`
budget now carries `inference_security_review` to completion (T-165 "Done when").

Reading the graph scorecard. `job_code_graph_index` publishes
`jobs/job_code_graph_index/default/current/out/code_graph_scorecard/graph-quality-scorecard.txt`
(and the JSON beside it; [code-graph index](code-graph-index.md#graph-quality-scorecard)); the report
shows the same text under "Code-graph quality". Read it top down: the first lines count scopes,
first-party functions, call sites agreed versus CodeQL-only, paths and how many are eligible, unclassified
sinks and excluded non-first-party facts. Per scope, `producers` names the cross-check producers that were
attached; `none attached` means every call site is CodeQL-only and the run has no second opinion, which
is what run `2026-11-14-0005` showed. The `fn` lines are the first-party functions, those on a
path or with a source or sink first (up to 5,000 per scope in the JSON, the rest and those without a
location counted), each with its call-site verdicts and the producers that agreed; a function with
`no agreeing producer` is unverified, not wrong. The `path` lines are the dataflow paths with source and
sink class, the sink location, `eligible` or the ineligibility reasons, the SARIF correlation state and
the producers; code flows that found no path are counted on the `paths` line. On a cpp smoke the paths in `src/request.cpp` into `send` must read `network_output ...
eligible` since T-5017; compare the path list against the answer key's planted flows, which all live in
first-party code, and treat `excluded:` counts as vendored code the graph deliberately left out.

Run `2026-11-14-0003` also predates the typed cppcheck profile (T-5018). Its 553 cppcheck observations
came from the former fixed `--enable=warning,style,performance,portability` argv, 330 of them
`unusedStructMember`, 74 `variableScope`, 46 `constVariablePointer`, 19 `constParameterPointer` and 10
`unreadVariable`. The shipped profile now enables `warning` only, so the next cpp smoke should show a
cppcheck observation count without those families (on the order of tens, not hundreds); the
container-execution receipt under the scan unit's scratch directory records the argv the run used, and
the `stylistic` lead count should fall accordingly. A count near 553 means the run did not pick up the
profile ([evidence collection](job_evidence_collection.md#source_sast)).

CodeQL coverage of a smoke needs the host's preinstalled CodeQL runtimes declared for the source image
and for the build profile the smoke compiles with (`native` for cpp; `java`, `go` and `dotnet` for
those smokes), as [review startup](review-startup.md#before-the-first-launch) describes; `review-start`
refuses or warns before submission when they are missing. The first three cpp smoke runs
(`2026-11-13-0001` to `2026-11-14-0003`) ran without them and recorded `TOOLCHAIN_UNAVAILABLE`, an
empty code graph and no CodeQL leads.

### Scoring a smoke run (T-5019)

`scripts/smoke-score.py` answers, for one completed run, "did it do the right thing and produce the right
things". It reads only the run's published records under `runs/<run-id>/` (the accepted index set,
each job's `current` attempt with its `status.json` and outputs, the review package assembly, the claim
projection, the finding packages, the gate and report documents, the graph scorecard, the model-execution
receipts and the review budget ledger), writes `data/verification/smoke-score.json`
(schema id appsec-review/smoke-score/1, closed JSON schema `docs/schemas/smoke-score.schema.json`) and the one-screen
`smoke-score.txt` beside it, and prints that summary. It never opens the target or calls a model.
With an answer key it also renders a scorecard PDF through the pinned LaTeX image by default;
use `--no-pdf` for scoring without tool execution. Those optional scorecard files and their receipt
also live under `data/verification/`. The module is `appsec_review.reporting.smoke_score`.

```bash
.venv/bin/python scripts/smoke-score.py --run runs/2026-11-14-0005
.venv/bin/python scripts/smoke-score.py --run runs/2026-11-14-0005 --answer-key ~/smoke-work/cpp/answer-key.json --no-pdf
```

Without `--answer-key` only the structural checks run; the key stays where the user keeps it (never under
`targets/`, never in the repository) and is read only when the user names it on the command line. Each
structural check is `pass`, `fail` or `not_applicable` (the dataset it needs was not published) and lists
the evidence paths it read; `not_applicable` is a named coverage gap of the run, not a pass.
See the [scorecard guide](smoke-scorecard.md) for separately authorized rendering and `--compare`.

| Check | What passes |
| --- | --- |
| `units_cover_first_party_once` | every first-party source file with a language is in exactly one review unit of the review job's package manifest |
| `first_party_files_have_facets` | every such file carries at least one facet tag in the `facets` tags shard (T-5008) |
| `no_lead_outside_first_party` | no admitted lead, package scope or claim entity resolves to a `vendored`, `sdk`, `generated` or `test` path under the run's resolved `source_dispositions` (T-165) |
| `classified_sink_paths_eligible` | every `dataflow_path` fact whose sink is classified is `direct_eligible` (T-5017); unclassified sinks are counted, not failed |
| `scorecard_lists_first_party_functions_once` | `job_code_graph_index` published `graph-quality-scorecard.json` (T-5016), each first-party function appears once and the totals agree |
| `jobs_terminal_status_tabulated` | every job directory has a readable completed attempt and every unit `terminal_status` is a `ProducerStatus` word; the table lists each job's completion status, duration, step and task times and declared gaps by code |

With the key, every planted item (true-positive code, true-positive dependency, fixed code, fixed
dependency, false positive) is matched by target-relative path plus line span, by the function's range from
the prioritization syntax facts when the key gives a function and no span, or by exact package, version and
advisory identifiers for dependency items; titles are never matched. The per-item record says whether the
file was in the accepted scope and its disposition, its facet tags, which leads hit it (family, scanner,
rule, admission or exclusion), which packages carried it (lane, package id, through its lead or through its
unit), the claims raised on it, the judge verdicts, the finding packages and their gate bucket, whether a
matching finding reached the report, and the citing source lines: a claim is on an item only when its primary site (the `affected_construct` evidence location, else the dossier source row with that predicate, else a locator in the finding title) falls inside the span; entry-point and other context citations never match. The
outcome compares that with the key's `expected_disposition`: a `reported` item is a hit when a matching
finding is in the report; a `reported-as-fixed` or `squelched` item is a hit when none is (the squelch
reason names the refuting claims). Items are `not_evaluable` while the run has no final report. The metrics
give recall per true-positive class, the squelch and fixed rates, and precision as the share of reported
findings that match a planted true positive, with the unmatched remainder counted separately; the
`complexity` block compares the key's high-complexity function with the prioritization ranking. Time per
job comes from each job's `status.json`, the step `lifecycle.json` records and the task-receipt `status.json` records, model calls and
tokens from the `data/inference-executions/` receipts, and budget use from the review job's `budget.json`.

The unit tests (`tests/unit/reporting/test_smoke_score.py`) build a synthetic run tree and a synthetic key;
the real key is never read by a test or an agent.

Each item also carries the one loss-funnel `stage` it reached and its `axis`; the per-axis metrics, the
radar-chart PDF under `data/verification/smoke-scorecard.pdf` (on by default with the key, `--no-pdf` to
skip) and the `--compare <other-run-id>` trend are described in [smoke-scorecard.md](smoke-scorecard.md).
