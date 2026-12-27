---
title: "Scripts"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Scripts

## Documentation generation

`scripts/generate-docs.sh` (or `.venv/bin/python scripts/generate-docs.py`) regenerates the
job inventory, guidance reference, job-page blocks, documentation indexes and the bounded
inference worker-turn JSON Schema from the capability catalog. `--check` reports
drift without writing; `--output-root test/tmp/<name>` writes an isolated reproduction.
The executive overview and its SVG are authored and are never generator outputs.

`scripts/generate-job-dossiers.py` projects `docs/generated/inventory.json`, `docs/docs-sync.json`,
and `docs/operations/job_*.md` into per-job Style 03 Markdown dossiers (`docs/jobs/markdown/`),
Letter Landscape vector-SVG PDF dossiers (`docs/jobs/pdf/`, via headless Edge), the stage index
(`docs/jobs/README.md`), and the Developer Guide Section 10 fragment
(`docs/generated/developer-guide-jobs.tex`); options include `--skip-pdf`, `--only <job_id>...`,
and `--workers N`. `scripts/build-developer-guide.sh` compiles `docs/developer-guide.tex` and
all embedded landscape dossiers into `docs/developer-guide.pdf` inside the offline
`appsec-review/tool-report-latex:1.0.0` container. See
[`docs/operations/report-rendering.md`](../docs/operations/report-rendering.md#developer-guide-and-per-job-style-03-dossiers).

The generator loads the checked-in `dev` recipe through the typed loader, with no profile
overlay or host observations. Its in-memory unbound image sentinels only satisfy loader shape
validation; they are neither emitted nor usable as execution evidence. It never launches jobs,
tools or models, reads a target or run, or loads runtime skill text. Missing task bindings remain
explicit [T-147](../docs/TODO.md) gaps, not claims that a task has no tool or model.

Authored metadata uses one-line YAML scalars (JSON-quoted when needed) and JSON-style string
arrays. Required fields are `title`, `kind`, `subsystem`, `status` and `last reconciled`; `jobs`
is a sorted, unique array when relevant. Status is `current` or `historical`; task progress lives
in the TODO registry. The reconciliation value comes from `docs/docs-sync.json` and does not
advance merely because generated views changed. Generated Markdown carries its notice as the
first body line after frontmatter; generated JSON carries it on its first line.

Current prose identifiers are checked against the source inventory. Historical records and
explicitly marked historical passages retain retired names; the TODO registry is planning data.
A historical passage uses balanced `<!-- historical:begin -->` and `<!-- historical:end -->`
markers around the preserved text. Those markers do not exempt its links. Missing historical
archive citations are separately reported under [T-148](../docs/TODO.md); new broken links are
not accepted as archive exceptions.

`docs/intelligence-buckets.json` assigns one primary-purpose bucket to each canonical catalog
tool and dataset output kind. The generator validates complete, unique assignments before
writing the tool and availability matrices, in Markdown and JSON. Composite outputs retain
their original schema, stage, sensitivity and authority; bucket membership never grants access.
The full JSON includes every bucket/language pair and separate producer/dataset declarations.
Source-backed not-applicable states are distinct from missing information, which names
[T-147](../docs/TODO.md) or [T-157](../docs/TODO.md). Configured candidates, input compatibility
and registry eligibility are not observed execution, language coverage or issued capabilities.

The paired operator entrypoints below have a bash script (`<name>.sh`, Linux and WSL) and a
PowerShell twin (`<name>.ps1`) with corresponding options (`--kebab-case` in bash,
`-PascalCase` in PowerShell). Run any of them with `--help` / `-Help` for the full option list.
Run them from any directory; they find the checkout themselves.

Platform: the review host runs Linux Docker in WSL. The stack and review twins take `-Wsl` (and
`-Distro`) to re-run the bash script inside WSL; without it they run `ops.py` with a local Python.
`compile-codeql-queries.ps1` always delegates to WSL on Windows. `render-report.ps1` runs natively.

## Lean model coverage

`scripts/lean-blocked-functions.py` counts which C++ features stop a target's own functions from getting a
Lean model, for one saved capture. A function that calls one without a model is counted under what stops
the callee. `--list` takes a function list such as `data/lean/ddnet/udp-functions-20.2.1.json`; `--under`
takes a source path instead. `--json` names the function that contains each blocker. It compiles nothing.

`scripts/lean-answerable-findings.py` reads the contracts and model manifests that the job
`lean_model_generation` wrote, from one or more folders. For each contract it counts the functions with a
model, those for which "no undefined behavior" can be stated, and those where a proof of that could refute a
finding: one about a read outside an array, one about a write outside an array, and one about something else. Below the table it lists the most common reasons. `--contract`
selects contracts by name and `--json` writes one row for each function. It proves nothing and starts no
container.

## Dagster stack

Logic: `deploy/dagster/bin/ops.py`. Details:
[`docs/operations/operator-scripts.md`](../docs/operations/operator-scripts.md#stack).

| Script | Purpose |
| --- | --- |
| `stack-start.sh` / `.ps1` | Start the Dagster stack, building only when requested or on the supported unpinned first-launch path; check health, the selected provider overlay and connectivity. |
| `stack-stop.sh` / `.ps1` | Stop the containers, keeping volumes; refuses while a run is active unless `--force`; `--purge-volumes --yes` removes data. |
| `stack-restart.sh` / `.ps1` | Stop and start the stack, or reload every Dagster image service (`--code-location-only`), keeping PostgreSQL. |
| `stack-rebuild.sh` / `.ps1` | Build the tooling image and recreate the stack with its selected provider overlay; source-only changes use reload instead. |
| `stack-status.sh` / `.ps1` | One-screen status: containers, health, compose files, image, active runs, disk. |
| `stack-logs.sh` / `.ps1` | Show one service's container logs. |

## Reviews

Logic: `deploy/dagster/bin/ops.py` and `review_run.py`. Details:
[`docs/operations/operator-scripts.md`](../docs/operations/operator-scripts.md#reviews).

| Script | Purpose |
| --- | --- |
| `review-start.sh` / `.ps1` | Launch `wave1_review` on the target the stack is built for; returns at once. |
| `review-watch.sh` / `.ps1` | Print one line per newly started job and the final status; exit 0/1 by status. |
| `review-status.sh` / `.ps1` | List recent runs and the active run's current steps. |
| `review-stop.sh` / `.ps1` | End the current review (every non-terminal run) with `SAFE_TERMINATE`; `--now` cancels at once. |
| `review-stop-id.sh` / `.ps1` | End one review by Dagster run id or application run id. |
| `review-recover.sh` / `.ps1` | Recover one failed application run: the existing steps in order (dispatches terminal, reconcile the submission, verify worker stop, `plan-repair`, one confirmation, `admit-repair`, resume), stopping at the first refusal. Adds no authority; `--dry-run` prints the commands and runs none. |
| `render-report.sh` / `.ps1` | Render a finished run's review report to PDF or single-page HTML (`--format pdf\|html`), or with `--kind telemetry` (`-Kind telemetry`) its end-of-run telemetry report (`--format pdf\|tex`; a PDF goes to `runs/<id>/data/telemetry/report/`); other output goes to `runs/reports/` by default. Details: [`docs/operations/report-rendering.md`](../docs/operations/report-rendering.md), [`docs/operations/telemetry-report.md`](../docs/operations/telemetry-report.md). |

`scripts/smoke-score.py --run runs/<run-id> [--answer-key <path>] [--pdf|--no-pdf] [--compare <run>]`
scores a completed smoke run offline: structural checks over the published records, and per-planted-item
scoring (loss-funnel stage, axis, per-axis recall, precision and coverage) when the user supplies the
answer key. It writes `data/verification/smoke-score.json` and `.txt` under the run and, with the key,
the scorecard `smoke-scorecard.tex`, `.pdf` (through the pinned LaTeX image) and its receipt; `--compare`
prints the per-axis trend from another scored run. It changes nothing else
([test targets](../docs/operations/test-targets.md#scoring-a-smoke-run-t-5019),
[smoke scorecard](../docs/operations/smoke-scorecard.md)).

For [decision quality](../docs/operations/smoke-scorecard.md#decision-quality), add
`--decision-quality <new-directory>` to a keyed invocation, optionally with
`--decision-labels <operator-json>`. This **replaces** the normal write/render action:
only the external directory receives `decision-quality.json` and `decision-quality.md`.
For a [matched comparison](../docs/operations/smoke-scorecard.md#paired-decision-comparison)
add `--decision-baseline <completed-run> --baseline-labels <baseline-json>` and use `/2`
labels for both runs. This is not the legacy `--compare` trend. No PDF, historical score
rewrite, inference call or target access is involved.

`scripts/cell-outcomes.py --run runs/<run-id> [--attempt attempt_0001] [--write]` reports where an inference
review run spent its cells: per role, attempt outcomes and the reasons attempts ended, retrieval tool errors,
token and turn counts; per package, attempts and successes; and model-call wall time by outcome and failure
code from the execution receipts. It reads ledgers, cell attempt receipts and model execution receipts, works on
a run that is still in its lanes (cells of an unsealed lane appear as `unattributed`), and writes
`data/verification/cell-outcomes.json` and `.txt` only with `--write`. Its numbers describe the run's spend,
never the target (T-5028).

`scripts/attack-chain-load.py --findings 2462 --work-dir test/tmp/<new-name> [--slots 8] [--batch-pairs 25]
[--chain-every N] [--chains-per-batch X] [--hub-share X] [--stub-cells]` works an attack chain queue of that many findings through the
real stage with a stub in place of the model and prints one JSON line per step: pairs, batches, seconds, peak memory of
that step and files written. It makes no model call. `--chain-every N` lets every Nth batch answer with
`--chains-per-batch` chains (an average, such as 1.75), which then pass both challenges, the publication, the final
units of the review with every finding package, sealing and a later job's load of the review. `--hub-share X` lets that
share of the chains start at one finding. `--stub-cells` writes a cell's receipt without its
prompt, budget and event log, which makes millions of pairs practical. `--read accepted|gate` repeats only the later
job's load on a finished `--work-dir`; `gate` checks every chain again.

`scripts/live-run-report.py --run-id <run-id> [--runs-root <dir>] [--host 127.0.0.1] [--port 8765] [--top-n 10] [--refresh-seconds 300] [--export-html <path>]` serves a read-only nested dossier-style HTML web page for an active or completed review run over stdlib HTTP with an automatic 5-minute (`300` s) browser refresh, or writes a single HTML snapshot with `--export-html`. It displays dispatch status, nested wave and job progress, summary stats (`# findings` and wall/model performance metrics), and the top `N` ranked findings, rendering a slanted diagonal `N/A` watermark when `# findings` is `0`. It reads run artifacts strictly read-only and refuses `--export-html` paths inside the run directory.

## CodeQL

| Script | Purpose |
| --- | --- |
| `run-readiness.sh` / `.ps1` | Operator host preparation (T-057 Phase 0): check daemon/checkout/environment, prepare operator key and committed public anchor, validate/build/smoke/report images, write ignored host bindings without a pin commit, sign pinned images and compile CodeQL packs. Stops at the first failure; `--from STEP` / `--only STEP` select work; `--dry-run` prints commands. Never pushes. On Windows it delegates to WSL. Details: [`operator-scripts.md`](../docs/operations/operator-scripts.md#run-readiness). |
| `compile-codeql-queries.sh` / `.ps1` | Compile, one pack at a time, the CodeQL packs that are not precompiled (the graph-export packs registered with `warm = true` in `rules/registry.toml`) into the shared compile-cache volume review runs mount. Skips the image's standard query packs and the CERT pack, which ship precompiled `.qlx`. Options: `--language`, `--ram` (default 7000 MB), `--threads` (default 8), `--dry-run`, `--allow-concurrent`. Run it after a CodeQL image/release change or any graph-export QL change, before review runs. Wraps `containers/build.py query-packs --warm`. Details: [`docs/operations/codeql-analysis.md`](../docs/operations/codeql-analysis.md#compiling-codeql-queries). |

## Development

| Script | Purpose |
| --- | --- |
| `run-tests.sh` / `.ps1` | Run a named pytest suite with a unique base temp under `test/tmp/` and a log file, then print and save the fixed report (counts, elapsed, tests over 10 s, every FAILED/ERROR id verbatim with its `E` lines, log/junit/timings paths) and, with `--baseline FILE`, the differential whose new failures decide the exit code; legacy suites report `known-failures.txt` entries as known. `--coverage PACKAGE` / `-Coverage PACKAGE` adds branch coverage JSON for `appsec_review` or one dotted submodule, also in parallel; the report prints its path and line/branch totals without changing the exit verdict. Raw `--cov*` and `-p no:cacheprovider` remain refused. `--acceptance PROFILE` / `-Acceptance PROFILE` selects strict isolated acceptance (default one, maximum two workers), including dependency-ready producers, verified post-cleanup OUTPUT detachment, fresh immutable-union checks and private consumers; whole checkpoints/seals remain strict and blocked descendants never count as executed. No known-failure exemptions. The approved three-member exhaustive series qualified at `856300ca` in fresh sequential two-worker invocations (35 executions / 31 unique); monolithic `review-exhaustive` remains unqualified, not an umbrella alias or cap increase. Selection/results: [acceptance guide](../docs/operations/bounded-acceptance.md); CLI details: [`operator-scripts.md`](../docs/operations/operator-scripts.md#run-tests). |
| `clean-temp.sh` / `.ps1` | Remove disposable state under `test/tmp/` (dry run unless `--yes`). Details: [`operator-scripts.md`](../docs/operations/operator-scripts.md#clean-temp). |

## Support files

| File | Purpose |
| --- | --- |
| `lib/common.sh` | Locates the checkout and interpreter (`APPSEC_PYTHON`, its `.venv`, the main checkout's `.venv`, then `python3`/`python`). Automatic candidates require >=3.11; an explicit `APPSEC_PYTHON` is used directly. The compatibility fallback is not permission to test with another checkout's environment. |
| `lib/common.ps1` | Dot-sourced by the PowerShell twins: finds the checkout (`APPSEC_REPO_ROOT`, the current directory, then the script location), translates paths for WSL and runs `ops.py` or the bash twin. |
| `known-failures.txt` | Pytest node ids that fail without this repository's changes; `run-tests` reports them as known. One `<node id> \| <reason>` per line. |
