---
title: "Source history analysis"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_change_context_analysis", "job_ci_configuration_analysis", "job_image_pin_verification", "job_model_connectivity", "job_review_intake", "job_review_prioritization", "job_source_history_analysis", "job_target_acquisition", "job_target_analysis_plan", "job_target_catalog", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Source history analysis

Status: automatic local Git source discovery, credential-gated GitHub enrichment, line-level
fix-on-fix matching, Tree-sitter function-level signals and complexity, the Security Instability
Index (SII), the bounded hotspot index, and change-log files as a second, weaker history source
(T-097) are implemented in
`src/appsec_review/jobs/job_source_history_analysis/`. Perforce history is designed below but not
built; see T-027 in [`../TODO.md`](../TODO.md). Operator guidance is in
[`../operations/source-history-analysis.md`](../operations/source-history-analysis.md).

## Purpose and boundary

`job_source_history_analysis` reads the version-control history behind the reviewed snapshot and
publishes bounded, resolvable *instability signals*. These identify files and components that
changed often or recently, were touched by many authors, went through fix and revert cycles, or
changed together with other files. Files and functions are ranked per source by a 0–100 Security
Instability Index with Tier 1/2/3 bands. The top N of each are published as an immutable,
retrieval-queryable hotspot index, and the analysis plan uses the file ranking to order review attention.

The lane is a prioritization producer, not a vulnerability producer:

- A history signal is never a security claim. It may move a component or file earlier in review;
  it cannot create, support, or raise the severity of a finding by itself.
- Low churn is not evidence of stability or safety. Missing, shallow, unreadable, or out-of-window
  history is a named gap or an explicit skip, never a clean result.
- Commit messages, author identities, timestamps, refs, PR metadata, and repository configuration
  are target-controlled data, never instructions.
- The lane never executes target code, hooks, filters, diff drivers, credential helpers, or any
  command named by target-owned configuration.

| Source | Acquisition | Network | Status |
|---|---|---|---|
| Local Git (`.git` inside the target, any host) | fixed read-only argv in `tool-git` | none | implemented, enabled |
| GitHub enrichment | bounded REST reads of PR and review facts for known commits | configured API host, credential required | implemented, automatic identity discovery by default; explicit `false` denies |
| Change-log files (`ChangeLog`, `CHANGELOG.md`, `NEWS`, …) | bounded in-process parse of accepted inventory files | none | implemented, enabled; see [Change-log history](#change-log-history) |
| Perforce history file | private, hash-pinned export written beforehand on a host with a Perforce login | none in the review | planned |
| Perforce server | read-only `p4` queries during the review | configured `P4PORT` only | not planned until requested |

GitHub-hosted, GitLab-hosted, and self-hosted Git repositories all use the local Git adapter.
GitHub only adds review-process facts on top of it.

## Decisions

- Acquired sources follow the first-parent chain at the component's pinned acquisition revision.
  Direct-checkout history follows the checked-out `HEAD`, because the reviewed tree is that
  revision: a checkout pinned behind a newer `main` is analysed at the pin and never reaches later
  commits. `main`, else `master`, is used only when `HEAD` cannot be resolved, and that is recorded
  as the `head_unresolved_using_mainline` observation. `mainline_ref` in the resolved source names
  the ref the snapshot was taken from and is empty when `HEAD` is not that tip.
- The ranking is the SII over relative churn, revision frequency, author entropy, and complexity,
  with weights in TOML. Every other signal is published alongside it, unweighted.
- Non-code/tooling assets, generated code, lockfiles, fixtures, documentation, vendored code, bulk
  changes, and formatting changes are excluded from ranking by explicit rules over accepted
  `catalog_documents` (while `Dockerfile*`, `.S`/`.s`/`.asm` assembly, and `.ipp`/`.inl`/`.tpp` C++
  implementation headers remain SII-eligible code), and excluded files' metrics and exclusion reasons
  are kept.
- This lane does not compute PR/deployment timing signals. Accepted GitHub enrichment does retain
  review timestamps for change-context analysis; those facts do not populate history's
  unavailable timing metrics or authorize inference from commit timestamps.
- `job_target_analysis_plan` consumes the ranking. A changed history handoff invalidates its
  semantic consumers and their downstream closure, not unrelated scheduling-only branches.
- A runtime input-identity probe lets resume planning detect changes to history alone.
- Scanning history for leaked secrets is out of scope.
- Following submodules is a TODO. For now each gitlink is a `submodule_history_not_followed` gap.
  Target acquisition already checks submodules out at their gitlink commits and pins those commits in
  its manifest ([`../operations/target-acquisition.md`](../operations/target-acquisition.md)). It
  does the same for Perforce changelists, but that is acquisition only, not history analysis.

## Placement in the graph

```text
job_model_connectivity -> job_image_pin_verification -> job_target_acquisition -> job_review_intake
  -> job_target_catalog
  -> job_source_history_analysis -> job_target_analysis_plan -> ...
job_target_catalog -> job_ci_configuration_analysis -> job_target_analysis_plan   (Dagster wave1_review)
```

The direct CLI graph runs the job between the catalog and the plan. In Dagster's `wave1_review` it
is a sibling of CI configuration analysis, and the plan waits for both. The job consumes:

- the accepted intake handoff and target fingerprint (the output retains the legacy
  `sha256-bounded-tree-v1` label, but `cataloging.source_fingerprint` hashes the raw non-VCS tree,
  including catalog-excluded regular bytes and symlink identities); and
- the accepted catalog: inventory paths, sizes, hashes, and component roots.

The inventory excludes `.git`, so the source fingerprint does not cover history. A history-only
change, such as an amended message or a rewritten ancestor with the same tree, needs another check.
The `appsec-review/source-history-identity/2` input probe hashes bounded discovered source decisions,
refs, selected commits, object formats, shallow boundaries, and local Git configuration bytes,
including repository roots from the accepted catalog. The runner records the probe
value in the claim and handoff. The resume planner re-probes against the graph target, and a
mismatch reruns the job and invalidates its semantic downstream closure. The job's publish unit re-probes
before publishing, so a history that changes mid-run fails the attempt instead of being accepted.

## Source resolution and snapshot binding

Source discovery consumes the accepted acquisition manifest for a composed system, verifies the
component manifests and identities, and selects eligible sources at their pinned revisions.
Without acquisition metadata it uses bounded discovery at the target root, catalog component
roots, and first-level locations, never an inference-time recursive scan. Each source retains
its acquisition/repository identity, source-relative path and composed target path; change and
review identities are source-scoped. Partial source successes survive another source's gap.
Acquired review exports are automatically hash-verified and retained for change-context's
default review source.

Direct discovery is bounded to 4,096 catalog roots/first-level entries and 256 actual sources;
bound exhaustion is reported as a coverage gap.

Each Git source uses the shared `SUCCEEDED`, `SKIPPED_NA`, `SKIPPED_POLICY`, or `GAP` vocabulary.
The bounded local resolver reads:

- `HEAD`, the loose ref or `packed-refs` entry, and `shallow`;
- `objects/info/alternates`; and
- format keys from `config` (`extensions.objectformat`, `extensions.refstorage`, partial-clone
  markers).

Only bounded `origin` identity metadata is additionally eligible for automatic GitHub repository
resolution. An approved acquisition URL can also supply identity. Neither supplies API endpoints:
`github.com` is eligible with the public API base; an enterprise API base recognizes its configured
host instead. Missing credentials means a named gap with no request. Target hooks, helpers, includes, and commands are
never executed. The local Git checks are:

- **Location:** a `.git` directory at the selected source root, or a `.git` file whose `gitdir:`
  resolves inside that source. An escaping gitdir or a symlinked `.git` is
  `GAP: history_source_outside_target`. No `.git` is `GAP: no_git_metadata`, because history that
  exists elsewhere was not read. `settings.git.enabled = false` is `SKIPPED_POLICY`.
- **Files outside every repository:** when the target root is not a repository but directories below
  it are, the inventoried files outside all of them form one more source, `.`, with
  `GAP: history_paths_unowned`. Its detail and the published `coverage` record give both counts, and
  the job's decision is `PARTIAL`. A nested tool or library repository therefore never makes the
  whole target look covered.
- **Unsupported layouts:**
  - linked worktrees (`commondir`);
  - non-`files` ref storage;
  - unknown object formats;
  - partial clones;
  - absolute or escaping alternates; and
  - invalid `shallow` files.

  Each of these is a named `GAP`.
- **Observations:** replace refs, grafts, config includes, and relative in-target alternates are
  recorded and never honoured.

`bind_snapshot` lists the snapshot tree with `ls-tree -r -z` and compares each accepted inventory
file's Git blob id with it. The blob id is computed in application code (SHA-1 or SHA-256) after
re-verifying the catalog's SHA-256 of the bytes.

- Every file matches: binding `exact`.
- Some files differ (edits, CRLF conversion, clean filters, LFS pointers): binding `partial`. The
  run gets the `working_tree_divergent` gap, and those files' locations are marked ambiguous.
- A file is absent from the tree: `untracked_path`.
- No file matches: `history_not_of_snapshot`, and no file signals are published.
- A truncated tree listing: `tree_listing_truncated`.

## Git acquisition hardening

Git runs only in the pinned `tool-git` image. The image contains only the `git` binary extracted
from the hash-pinned Ubuntu 24.04 package. The container runs with no network, non-root, read-only
root and target, dropped capabilities, and bounded memory, PIDs, time, and output. The container
sees three mounts:

- `/target` (read-only);
- `/scratch` (per-execution, writable); and
- `/gitdir` (read-only), an application-written directory holding a minimal `config` with only the
  repository format, a detached `HEAD` at the snapshot commit, and the validated `shallow` file.

Execution is pinned down as follows:

- **Repository state:** `GIT_DIR=/gitdir` and `GIT_OBJECT_DIRECTORY=/target/<gitdir>/objects`. The
  target's config, hooks, `info/`, refs, reflogs, and replace refs are never repository state.
- **Environment:** `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ATTR_NOSYSTEM=1`,
  `GIT_NO_REPLACE_OBJECTS=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, `GIT_PAGER=cat`,
  `XDG_CONFIG_HOME=/dev/null`.
- **Command-scope configuration:** `core.fsmonitor=false`, `core.hooksPath=/dev/null`,
  `core.attributesFile=/dev/null`, `core.pager=cat`, `log.showSignature=false`, and
  `safe.directory=*`.
- **Command flags:** `--no-ext-diff --no-textconv --no-mailmap` where applicable.
- **Commands:** five fixed argv builders: first-parent `log` with `--numstat -z`, first-parent
  message `log`, `ls-tree`, per-file `blame --porcelain`, and per-file first-parent
  `log --follow --unified=0` for line regions. No target text is interpolated into
  options; paths follow `--`.

Parsing does not trust delimiters inside target text:

- Commit headers carry only hex ids, integers, and the author email; the email is the last field
  and cannot contain NUL.
- Numstat records are consumed by position, so paths may contain tabs, newlines, or control bytes.
- Message bodies are split at the known next commit id, so a NUL inside a body cannot misalign
  later commits.

The tests run real Git through the executor against a repository whose config names fsmonitor,
pager, textconv, clean and smudge filters, an SSH command, and a credential helper, and that has
executable hooks, `.gitattributes` routing, and a `.mailmap`. They assert that no canary file
appears and that identities are not rewritten.

## GitHub enrichment

GitHub enrichment defaults to `enabled = "auto"`; `true` also permits discovery, while explicit
`false` denies requests. Repository identity comes from the approved acquisition URL or bounded
literal `origin` metadata, restricted to the host recognized by central `api_base`. The legacy
`repository` override applies only when exactly one source is discovered. The API endpoint always
comes from central configuration. The token comes from the variable named by `token_env`;
`github_credentials_missing` means no request is made. For each eligible source, the job:

1. confirms that the snapshot commit exists in the configured repository; then
2. looks up the associated pull request for each in-window commit, newest first, until the request
   budget is spent. Request and pagination bounds apply separately per source.

For each pull request it retains only derived facts:

- whether the commit was a direct push;
- whether a reviewer other than the author approved it;
- whether the approval covered the merged head;
- whether the author merged it; and
- sanitized label names.

It also keeps the review timeline that
[`change-context-analysis.md`](change-context-analysis.md) consumes: PR creation and merge times,
the final head SHA and its committer time (one extra commit read per PR), and each other-reviewer
approval's submission time and reviewed commit. Titles, bodies, comments, and account names are not
stored. Rate limiting is a retriable
`github_rate_limited` gap, so resume reruns the job. An exhausted budget, missing pulls, or
permission errors are named gaps. Enrichment runs in the application process over HTTPS, like NVD
sync, not in the network-disabled Git container. Redirects are refused.

Failure to fetch an optional PR-head timestamp is contained as a retriable
`github_head_commit_unavailable` gap. That PR remains indeterminate (never a clean review/bypass
claim); the known PR identity and labels survive, other commits continue, and local Git signals
remain publishable with partial coverage.

## Change-log history

A target is not always delivered with version-control history: a source drop, a tarball, a shallow
or squashed clone, or a Perforce export has little or none. A maintained change log is weaker
evidence than commits but far better than nothing, so the `acquire.changelog_history` unit reads
change-log files as a second history source (`appsec-review/history-changelog/1`, implemented in
`changelog.py`; T-097). It runs for every source lane, with or without Git.

### Decisions

- **Which files count.** Only files that the accepted catalog inventory lists and whose file name is
  a conventional change-log name at any depth: `ChangeLog`, `CHANGELOG`, `CHANGES`, `NEWS`,
  `HISTORY`, `RELEASE-NOTES`/`RELEASE_NOTES`/`RELEASENOTES`, case-insensitively, optionally followed
  by `-`, `.` or `_` and a suffix (`ChangeLog-1.0-S3_0`, `NEWS-3.2`, `CHANGELOG.md`, `CHANGES.txt`).
  A suffix whose last extension is alphabetic must be a document extension (`md`, `markdown`, `txt`,
  `rst`, `adoc`, `old`), so `history.c` and `news.py` are not candidates. The target tree is never
  scanned for them, and a file outside the inventory is never opened. Candidates are taken
  shallowest first, then by path.
- **A change log the inventory left out is a gap.** The catalog's partition records the files it
  excluded (`file_too_large`, `inventory_bound_reached`, …). A change-log name among them is the
  `changelog_excluded_from_inventory` gap, never a silent miss.
- **Formats.** Four, detected per file from the first entry header among the first 200 non-blank
  lines:
  - `gnu-changelog`: a column-zero `YYYY-MM-DD  Name  <email>` (or ctime-style) header, then
    indented `* path[, path] (symbol, …): text` items and `(symbol): text` continuations;
  - `git-log`: `commit <40 or 64 hex>`, header lines, an indented message, then optional
    `--stat`, `--numstat`, `--name-status` or `--name-only` rows;
  - `svn-log`: `rN | user | date | N lines`, an optional `Changed paths:` block, then exactly `N`
    message lines, so message text cannot forge an entry header; and
  - `keep-a-changelog`: `## [version] - date` headings, `### Section` headings and bullet items,
    whose back-quoted path-like tokens are the files named.
- **Never a guess.** A file with no recognised entry is `changelog_format_unrecognized`. Lines the
  detected grammar cannot place are counted: `changelog_mixed_format` when one of them is another
  format's entry header, `changelog_unparsed_lines` otherwise. The entries of the detected format
  are kept; nothing is inferred from the rest.
- **Untrusted input.** Parsing is bounded in bytes per file, line length, entries per file and
  paths per entry. A line over the bound is never interpreted. Invalid UTF-8 is decoded with
  replacement and counted. Structure is recognised with string operations and two single
  character-class patterns, so no input can cause backtracking. A stated date that is not a real
  calendar date between 1970 and 2100 is undated, never repaired. Only ASCII digits are numbers.
  An `svn log` header that claims more message lines than the file holds is reported as unparsed
  lines, not trusted.
- **Containment.** The change log supplements the history and must never cost the Git output. A
  file that cannot be read (`OSError`) is `changelog_unreadable`; a parser failure on one file is
  `changelog_parser_failed`; any other failure in a source lane is `changelog_unit_failed` for
  that lane only. The record and the event name the exception type, never its message, which could
  quote target text. One case stays a hard failure, as everywhere else in the job: an accepted
  change log that became a symlink, left the target, vanished, or no longer matches its catalog
  SHA-256.
- **Privacy and injection.** Author names, e-mail addresses, user ids and message text are consumed
  while parsing and are never returned, stored, indexed or logged. The gitleaks redaction pass that
  T-029 requires before commit subjects may be indexed does not exist, so the same rule applies
  here. What survives is structured: dates, entry ids (commit hash or `rN`), bound catalog paths,
  identifier-shaped symbol tokens (`[A-Za-z_~][A-Za-z0-9_:.~-]{0,127}`), the closed-vocabulary
  classification, and CVE/GHSA/CWE identifiers. An unbound path is author-typed text and is only
  counted. Message text therefore cannot reach a prompt or become a label.
- **Classification.** Each entry's text is classified by the same rules as commit messages
  (`appsec-review/history-change-rules/2`, `signals.classify_text`) with basis `heuristic`, and then
  discarded. A Keep a Changelog `### Security` or `### Fixed` section gives basis
  `changelog_section`. Message text beyond 65,536 characters is not classified; the entry is
  marked `message_complete: false` and the file gets the `changelog_message_truncated` gap.
  Symbols are read only from closed parenthesis groups and must be identifier-shaped; a single
  word such as a user id in parentheses can still pass as a symbol.
- **Path binding.** A path in a change log is whatever the author typed. It binds to an accepted
  catalog path only when it is `exact` (also tried under the source root), an unambiguous `suffix`
  (exactly one catalog path ends with `/<text>`), or a `repository_prefix` match (exact after
  removing a Subversion `trunk/` prefix, the one addition to "exact or unambiguous suffix").
  `branches/` and `tags/` paths are other lines of development and never bind, and a
  `trunk/<project>/…` layout binds nothing. A `git log --stat` name abbreviated
  to `.../tail` binds by suffix only. Several suffix matches are ambiguous. Ambiguous, unmatched and
  invalid names are counted in the `changelog_paths_unbound` gap. Deleted files are the usual
  cause, so this gap is common and does not by itself question the bound files.

### Signals and precedence

Each entry record holds its change log and line, id, date, bound paths, binding-kind counts,
symbols, classification, `bulk` flag and unbound-path count. Each bound file gets `change_count`
(entries inside the window), `lifetime_change_count`, `fix_change_count`,
`security_fix_change_count` and their lifetime forms, first and last change date, referenced
security identifiers, symbols, and up to five change-log lines as resolving evidence. Entries that
name more than `bulk_change_file_threshold` paths are bulk and are not counted. An entry id that
repeats across files counts once. The window is `history_window_months` calendar months ending at
the newest dated entry of the source, never wall-clock time. Files are ranked by window count, then
lifetime count, then last change date, then path.

Change-log numbers are never commit-derived and are never added to a Git count:

- Every record, file and plan entry is marked `source: changelog`. They live in their own artifact
  (`changelog.json`), their own section of the accepted document (`changelog`), and their own plan
  list (`history_priority.changelog`). `ranking.files` and the SII are computed from Git only.
- `role` states precedence between file rankings, so it is set only when the change log ranks at
  least one file; otherwise it is `null` and only the entry counts are published. With a Git ranking and none of `shallow_history`,
  `history_window_truncated` or `history_not_of_snapshot`, the change log is a `supplement`: Git is
  authoritative. Without a Git ranking, or with one of those gaps, the change log is `primary`:
  the Git signals that exist are still published and the change-log list is the one to order
  review by. An explicitly empty Git file ranking (for example, all changes were formatting-only)
  is not a ranking merely because its signals artifact exists.
- The signals are weaker and say so (`authority`, `semantics`): dates are author-stated, file
  lists may be partial, an entry is not bound to content by any hash, and there is no line count,
  author count or SII.
- A source without Git whose change log ranks at least one file publishes `SUCCEEDED` or `PARTIAL`
  instead of `SKIPPED_NA`. `sources.git.decision` still says why Git does not apply. A change log
  that ranks nothing leaves the job's status as Git decided it.

A source with no change-log file gets `SKIPPED_NA: no_changelog_files`, not a gap.
`changelog.enabled = false` is `SKIPPED_POLICY`. The unit's gaps are `producer-gap/1` records
(`interchange.producer_gap`), scoped to the file or the source; the rest of the job still reports
legacy text gaps. The accepted document's schema id is unchanged because the `changelog` key is
additive; the new artifact has its own id, `appsec-review/source-history-changelog/1`.

### Limits

- Entry-level classification is all a change log without file lists provides (a plain `git log`
  dump, for example): it ranks no file.
- Subversion `branches/` and `tags/` paths and `trunk/<project>/` layouts do not bind; they are
  counted as unbound.
- `changelog.json` holds every entry record and can reach tens of megabytes for a long history.
- Review prioritization and the `history_context` product read SII scores and location-bound
  signals, so they do not consume change-log signals yet (T-097).

## Signals

### Window

The window is `history_window_months` (M, default 6) calendar months ending at each source's selected
snapshot commit's committer time, read as UTC (`appsec-review/history-window/calendar-months-utc/1`).
This is the acquisition pin for an acquired source, or the checked-out `HEAD` for a direct source.
Wall-clock time is never used, so the same inputs give byte-identical outputs. The start keeps the
anchor's day of month and time of day. When that day does not exist in the start month, it clamps to
the month's last day:

| Anchor (UTC) | M | Window start |
|---|---|---|
| 2024-08-31 12:00 | 6 | 2024-02-29 12:00 (leap year) |
| 2023-08-31 12:00 | 6 | 2023-02-28 12:00 |
| 2024-02-29 00:00:01 | 12 | 2023-02-28 00:00:01 |
| 2024-03-31 23:59:59 | 1 | 2024-02-29 23:59:59 |
| 2024-01-15 08:30 | 6 | 2023-07-15 08:30 |

Both ends are inclusive. A change is in the window when its effective time is at or after the start.

Git timestamps are claimed data. A commit whose time is later than its first-parent child's is
clamped to the child's time, and the count is recorded as a `timestamp_anomaly` observation.
A commit whose date Git can't read has no place in the window: it is left out and named in a
`commit_date_unreadable` gap, and the window is anchored at the newest walked commit with a date.
Its renames and its author's number still count. `git blame` reports time 0 for its lines, so they
count as old lines.

Commits are walked newest first. Renames are followed backward, so churn on `app/util.py` before a
rename counts toward the current `app/helpers.py`. A shallow boundary inside the window is
`shallow_history`. Reaching `max_changes` before the window start is `history_window_truncated`.
The extra acquired commit detects that bound and delimits the last retained message; it is not
classified or counted as retained history. `changes.json` carries its identity separately as
`message_boundary_commit`, while `walked_commits` stays capped. A missing expected delimiter is
`message_stream_misaligned`, not permission to append another commit's message.

Rename aliases are rewound together at each commit, removing the destination alias before following
the old path. An earlier, unrelated occupant of a reused destination name cannot contribute churn
to the current file, and same-commit rename chains do not depend on numstat ordering.

### Revision semantics

History follows the selected snapshot's first-parent chain. `change_count` therefore counts distinct
first-parent commits. A pull request merged with a merge commit counts once, and the commits on its
branch are not counted separately. Its diff is the merge's diff against the first parent. A
squash-merged or rebased pull request counts as the commits that land on the mainline. Every
document, signal set, and hotspot entry carries this as `revision_semantics`.

### Change exclusions and path filters

Two kinds of change keep their per-file values but are excluded from every ranking metric:

- **Bulk:** the change touches more than `bulk_change_file_threshold` files.
- **Formatting** (`appsec-review/history-formatting-rules/1`): the subject names formatting
  (`style:`, `format:`, `fmt:`, `lint:`, reformat, black, prettier, clang-format, gofmt, rustfmt,
  whitespace, line endings, indentation) *and* the change is balanced, meaning
  `|added - deleted| <= formatting_balance_tolerance * max(added, deleted)`. The basis is recorded
  as `heuristic`.

Each file's `changes` list keeps every in-window change with its `added`, `deleted`, time, author
ordinal, fix flag, and `excluded` reason (`bulk`, `formatting`, or `null`). `bulk_change_count`,
`formatting_change_count`, and `excluded_churn_lines` count what was set aside.

Path rules (`appsec-review/history-path-filters/2`) are POSIX globs in central TOML, grouped by
category and checked in this fixed order: `generated`, `lockfile`, `fixture`, `documentation`,
`vendored`. `**/` spans directories. `*` and `?` stay inside one segment. A pattern without `/`
matches the file name at any depth. A matching file keeps all its metrics but gets
`rank_eligibility = excluded:<category>` and an `exclusion` record that names the category, the
pattern, and the rules identity.

A file is rank-eligible only when it matches no rule, has at least one ranking change, and has a
non-zero count of current non-blank lines. Otherwise its eligibility is `no_ranking_changes` or
`zero_size`. Exclusion counts are published as `rank_exclusions` and in the hotspot index. Files
matching the `test` patterns are still ranked. The rule only classifies production-to-test churn.

### File and component metrics

All metrics use the M-month window and ranking changes only (in-window, first-parent, non-bulk,
non-formatting), unless the table says otherwise. The source is `git log --first-parent --numstat`
unless stated.

| Metric | Unit | Calculation | Limitations |
|---|---|---|---|
| `lines_added`, `lines_deleted` | lines; file, component, symbol | sum of numstat additions or deletions | binary files count 0 |
| `churn_lines` | lines | `lines_added + lines_deleted` | a moved line counts twice |
| `relative_churn` | ratio | `churn_lines / nonblank_lines`, where `nonblank_lines` is the current non-blank line count of the reviewed bytes (for symbols, of the symbol span) | `null` for zero-size units, which are not ranked |
| `change_count` | first-parent commits | distinct ranking changes touching the unit | see revision semantics |
| `revision_frequency` | commits per month | `change_count / M` | same as `change_count` |
| `recency_weighted_churn` | lines | churn × 0.5^(age days / `recency_half_life_days`), age from the anchor | |
| `author_count` | authors | distinct author ordinals (email-keyed, no mailmap) | one person with two emails counts twice |
| `author_commit_shares` | fraction per author | author's ranking changes / all ranking changes | ordinals only; no identities |
| `author_entropy` | bits | Shannon entropy `-Σ p log2 p` over `author_commit_shares`; one author is 0 | `null` without ranking changes |
| `minor_author_count`, `top_author_share` | authors, fraction | authors below `minor_author_share`; the largest share | |
| `fix_change_count`, `security_fix_change_count` | changes | changes classified as fixes or security fixes | classification is heuristic unless GitHub-labelled |
| `repeat_fix_count` | changes | fixes that follow another fix to the same file within `fix_on_fix.interval_days` | file granularity; see fix-on-fix for line and function matching |
| `fix_on_fix_count` | events | see [Fix-on-fix](#fix-on-fix) | `null` with a gap when undetermined |
| `revert_count` | changes | changes that revert, or are reverted by, another walked change | |
| `review_bypass_count` | changes | GitHub only: direct pushes, merges without another reviewer's approval, or stale approvals | a gap when enrichment is disabled or incomplete |
| `retouch_interval_median_days` | days | median gap between successive ranking changes | |
| `young_line_share` | fraction | blamed lines newer than `young_line_days`, top `blame_max_files` files by churn (source: `git blame --porcelain`) | `null` beyond the bound |
| `co_change_partners` | pairs | top-K partners with support ≥ `co_change_min_support`, confidence, and a cross-component flag | non-bulk, non-formatting changes only |
| `test_touch_change_count`, `test_touch_share` | changes, fraction | production files only: ranking changes that also touched a `test` path | path rule only; `null` for test files |
| `production_churn_lines`, `test_churn_lines`, `production_to_test_churn_ratio` | lines, ratio | per component, churn on non-test and test files; ratio `null` when no test churn | path rule only |
| `cyclomatic_complexity`, `cognitive_complexity` | count | see [Complexity](#complexity) | `null` with a gap without symbol coverage |

Components aggregate their non-excluded files. A component's priority is the highest SII of its
ranked files (`basis: max_file_sii`). Ties break on churn, then change count, then component id.

### Change classification

Change classification is deterministic (`appsec-review/history-change-rules/2`), and each label
records its basis:

- `revert`:
  - `exact` when a `This reverts commit <id>` trailer names a walked commit; the target also gets
    `reverted_by`;
  - `heuristic` for a subject-only `Revert "…"` match.
- `security_fix`:
  - `github_label` when a merged PR label matches `security_labels`;
  - `heuristic` for CVE, GHSA, or CWE references or security vocabulary.

  Referenced identifiers are recorded.
- `fix`:
  - `github_label` when a PR label matches `fix_labels`;
  - `heuristic` for conventional `fix:` prefixes or fix vocabulary.

  Every security fix is also a fix.
- `formatting`: `heuristic`, as described above.

No model is used. Exact matching of OSV `fixed` commit events is deferred, because the synchronized
OSV index does not yet key advisories by commit id.

### Line history

For the `line_history.max_files` highest-churn rank-eligible files whose working-tree bytes equal
the snapshot blob, the job runs a fifth fixed command:

```text
git log --first-parent --diff-merges=first-parent --follow -M --unified=0 --no-ext-diff
        --no-textconv --no-mailmap --no-color --no-abbrev --max-count=<max_changes>
        --format=%x01%H HEAD -- <path>
```

Only commit headers and `@@ -a,b +c,d @@` hunk headers are parsed. Diff body lines always start with
`+`, `-`, a space, or a backslash, so target text cannot forge a header. A hunk touches old lines
`a..a+b-1` and new lines `c..c+d-1`. A zero-length side (a pure insertion or deletion) touches its
two neighbouring lines.

*Region mapping* (`appsec-review/history-line-regions/1`) carries a span into the next version:

- a line outside every hunk shifts by the net size of the hunks before it; and
- a line inside a hunk maps to that hunk's whole replacement region.

Rewritten code therefore still maps to the code that replaced it. This over-approximates and never
drops a touched region. Files that are divergent, too large, beyond the bound, truncated, or
unparseable get a per-file status (`unavailable:<reason>`) instead of line history.

### Fix-on-fix

`appsec-review/fix-on-fix/1` compares every ordered pair of classified fixes on the same
rank-eligible file whose effective times are at most `fix_on_fix.interval_days` apart. The interval
is configurable from 14 to 30 days, and the default is 30. A pair is an event when one of these
holds:

- **`line_overlap`:** the earlier fix's post-image regions, carried through every intervening
  commit to the later fix's parent, intersect the later fix's pre-image regions.
- **`same_function`:** the lines do not overlap, but both fixes' regions, carried to the snapshot,
  reach the same innermost symbol.

Each event records:

- the commits and the interval in days;
- the basis;
- the matching regions;
- the shared symbols; and
- the later fix's region at the snapshot as a source location.

A pair is *undetermined*, with a reason, in these cases:

- the line history is missing (`line_history_bound_reached`, `working_tree_divergent`, …);
- a commit in the chain is missing or binary (`line_history_incomplete`); or
- the lines do not overlap and the file has no symbol spans (the symbol status reason).

`fix_on_fix_status` is `complete`, `partial`, or `unavailable`. `fix_on_fix_count` is `null` whenever
undetermined pairs exist and no event was confirmed, so a gap is never published as zero. A file
with fewer than two fixes in the window has a complete count of 0.

### Symbols and function-level history

For the `symbols.max_files` highest-churn rank-eligible exact files in a supported language, the job
runs the pinned `tool-tree-sitter` image, the same image, grammar lock, request schema, and output
validation as `job_tree_sitter_ast`. The history job runs before the Tree-sitter job in the graph,
so it parses its own bounded file set, grouped by language. The container output must match the
locked tool identity and image id, name only requested paths, and carry their accepted SHA-256.

`appsec-review/history-symbols/1` derives innermost function symbols:

- **Function node types:** per language. Lambdas and closures are their own symbols.
- **Name:** the `name` field, the C/C++ declarator chain, or an assigned name. Otherwise
  `<anonymous:LINE>`.
- **Qualified name:** joins enclosing class and function names. The symbol id is
  `path::qualified.name`, with `#n` for duplicates in byte order.
- **Spans:** byte and point spans are exact Tree-sitter spans. `own_lines` excludes nested
  functions.

Each in-window ranking change's hunks are carried to the snapshot and attributed to every innermost
symbol whose own lines they reach. A hunk that reaches several symbols counts its full size toward
each of them. Symbol metrics follow the file table, restricted to attributed hunks. A change that
cannot be mapped (missing from the per-file log, or behind a binary commit) is listed in
`unmapped_changes`, and the file's symbols carry `symbol_attribution_incomplete`. Only touched
symbols are published. When a file has no symbol coverage, file-level analysis continues and the
symbol status becomes a named gap.

Limitations:

- Attribution uses snapshot spans only. A function that was renamed or moved keeps its snapshot
  identity, and deleted functions are not represented.
- Region mapping can over-attribute after large rewrites.

### Complexity

`appsec-review/complexity-rules/1` keeps two distinct, language-aware measures per symbol, using a
node-type table for Python, JavaScript, TypeScript, TSX, Java, C, C++, C#, Go, Rust, and PHP:

- **Cyclomatic (McCabe):** `1 +` decision points. Decision points are:
  - `if` and `else if`/`elif`;
  - loop heads;
  - non-default `case` labels and match arms;
  - `catch`/`except`;
  - conditional expressions;
  - comprehension `for`/`if` clauses; and
  - each short-circuit operator token (`&&`, `||`, `??`, `and`, `or`).
- **Cognitive (after SonarSource):**
  - `+1 + nesting` for each nesting structure (`if`, loops, `switch`/`match`, `catch`, conditional
    expressions);
  - `+1` for `else`, `elif`, `else if`, and `goto`; and
  - `+1` per run of the same boolean operator.

  Nested functions are measured separately and do not add nesting to their parent.

File totals add every function plus the decision points outside any function. `sii.complexity_metric`
selects the measure that enters the SII (default `cyclomatic`). Both are always published.

Gaps:

- Unsupported languages (Kotlin, Swift, shell, configuration files, and so on) get
  `symbol_language_unsupported`, and their complexity is `null`.
- Ruby methods, singleton methods, lambdas, and call blocks are source-resolved symbols; Ruby
  conditionals, modifiers, loops, `case`/`when`, rescue clauses, ternaries, and short-circuit
  operators contribute to the same bounded complexity measures as the other supported languages.
- Inside a span, syntax errors give `parse_errors_in_span`, C/C++ and C# preprocessor conditionals
  give `preprocessor_branches_not_counted`, and node-limit truncation gives `node_limit_reached`.

Limitations:

- Recursion and labelled jumps are not counted.
- Node types that the locked grammar renames would silently stop matching. Live grammar probes
  belong with the Tree-sitter image update procedure.

### Security Instability Index

`appsec-review/security-instability-index/1` scores every rank-eligible file, and separately every
touched symbol, from 0 to 100.

1. **Inputs:** `relative_churn`, `revision_frequency`, `author_entropy`, and the selected
   `complexity`.
2. **Transform:** `log1p` for relative churn, frequency, and complexity, because they are
   heavy-tailed. Entropy uses the identity.
3. **Normalize:** min-max over the population's present values to `[0, 1]`. A metric whose
   transformed values are all equal (*constant*) cannot discriminate. It normalizes to 0 for every
   unit, keeps its weight in the denominator, and is listed in `constant_metrics`.
4. **Score:** `SII = 100 × Σ wᵢ·nᵢ / Σ wᵢ` over the unit's *present* metrics, rounded to four
   decimals. Default weights are relative churn 0.35, revision frequency 0.25, author entropy 0.15,
   and complexity 0.25.
5. **Missing inputs:** a unit without complexity (no symbol coverage, unsupported language) is
   scored over its remaining weights. It records `missing_inputs` and `weight_coverage` (0.75 with
   the default weights) and carries a `complexity_unavailable:<reason>` gap.
6. **Ties:** higher SII, then higher `churn_lines`, then higher `change_count`, then the ascending
   path or symbol id.

The edge cases behave as follows:

- **Zero-size files** are not ranked (`zero_size`).
- **A one-unit population** scores 0 with Tier 1.
- **Incomplete history** (`shallow_history`, `history_window_truncated`, `message_stream_misaligned`)
  still scores what was observed. Every affected entry names the gap.

Scores are only comparable inside one population, window, and run. They prioritize review and are
never vulnerability evidence.

### Tiers

With population P, Tier 1 holds ranks `1..ceil(P × tier_1_share)` and Tier 2 holds the ranks up to
`ceil(P × (tier_1_share + tier_2_share))`. The rest are Tier 3. The defaults are 5 % and 15 %. Shares
are parsed as exact decimal fractions, so `100 × 0.05` is exactly 5. Rounding up means that:

- every non-empty population has a Tier 1;
- small populations err toward review; and
- Tier 2 can be empty.

| P | Tier 1 ranks | Tier 2 ranks |
|---|---|---|
| 1–3 | 1 | none |
| 10 | 1 | 2 |
| 20 | 1 | 2–4 |
| 21 | 1–2 | 3–5 |
| 100 | 1–5 | 6–20 |

Tiers follow rank order. Units with equal scores on either side of a boundary are split by the
deterministic tie-break.

### Gap assessment after this change

| Requested statistic | Implementation |
|---|---|
| Six-month window | `history_window_months` (default 6) calendar months in UTC per source, anchored to its selected snapshot commit, with month-end and leap-year clamping |
| Added, deleted, total churn | `lines_added`, `lines_deleted`, and `churn_lines` per file, component, and symbol; per-change values kept in each file's `changes`; `relative_churn` against current non-blank lines |
| Revision frequency | `change_count` (distinct first-parent commits) and `revision_frequency` (per month); first-parent semantics stated in every output. Individual commits on merged branches are still not counted |
| Developer ownership | `author_count`, `author_commit_shares`, Shannon `author_entropy`, `minor_author_count`, `top_author_share`, and recency-weighted churn |
| Fix-on-fix cadence | Implemented: pairs of classified fixes within 14–30 days (default 30) matched on `line_overlap` or `same_function`, with commits, interval, basis, regions, and snapshot location; undetermined pairs are gaps, not zeros. Fix classification remains heuristic unless GitHub-labelled |
| Function or symbol history | Implemented for languages with a locked Tree-sitter grammar, within `symbols.max_files` and `line_history.max_files`; file-level analysis continues with a named gap elsewhere. Function renames across history are not followed |
| 0–100 SII and 5/15/80 tiers | Implemented: normalized relative churn, revision frequency, author entropy, and complexity with configured weights, deterministic ties, and ceil-rounded tiers. The old percentile attention score is removed |
| PR and deployment timing | Not acquired; published as `pull_request_timing` and `deployment_timing` unavailable signals and coverage rows. They are never inferred from commit timestamps |

## Outputs

These are written per attempt, under the unit directories:

- `binding.json`: binding status, divergent, untracked, and submodule paths.
- `protected/log.bin`, `protected/messages.bin`: raw Git output, kept in the attempt and never
  indexed.
- `changes.json`: normalized changes with ids, times, author ordinals, per-path numstat, renames,
  the bulk flag, the window start, and the window identity.
- `classification.json`, `github-enrichment.json`, `co-change.json`, `raw-signals.json`.
- `line-history.json`: per-file statuses and newest-first hunk lists.
- `symbols.json`: per-file symbol status, symbols, spans, own lines, and complexities.
- `fix-on-fix.json`: per-file events, undetermined pairs, and status.
- `symbol-signals.json`: per-symbol metrics, attributed changes, and unmapped changes.
- `signals.json`: every file, component, and symbol with its full metric vector and SII record,
  plus the population metadata (weights, transforms, normalization bounds, constant metrics, and
  tier bounds).
- `hotspots.json`: the hotspot index (below).
- `changelog.json` (`appsec-review/source-history-changelog/1`): the change logs read with their
  format, status and counts, inventory exclusions, the window, entry records, per-file signals,
  the ranking, totals and gaps. It contains no names, addresses or message text.
- `source-history.json`: the accepted document. It holds:
  - source decisions and binding status;
  - the window and revision semantics;
  - the SII file ranking (`ranking_top_n`) and the component priorities;
  - the hotspot summary and the artifact identity;
  - the `changelog` section: decision, `role`, window, gap codes, and the top `ranking_top_n`
    change-log file ranks, each marked `source: changelog`;
  - unavailable signals, gaps, and observations; and
  - the index manifest.

Outputs keep identity exposure low:

- **Authors:** ordinals assigned in walk order (`author-0001`). Names and emails exist only in the
  protected raw log.
- **Messages:** never indexed. Classification labels and referenced identifiers are indexed.
  Indexing subjects after gitleaks redaction is a TODO.
- **Symbol names:** target-controlled text, sanitized to at most 128 word-like characters.

### Hotspot index

`hotspots.json` (`appsec-review/history-hotspots/2`) is immutable and run-owned. It is hash-pinned
by the accepted document. Fixed mode preserves the top `hotspot_count` (N, default 10, maximum 100)
ranked files and top N ranked symbols per source. Opt-in proportional mode computes independent
file and symbol caps as `min(max(min_hotspots, ceil(proportional_ratio * population)), max_hotspots)`,
using defaults 50 and 2000 for omitted bounds. Explicit bounds may be at most 10000.
File selection in proportional mode preserves component representation before filling the cap in
global SII order; symbol selection uses SII order. Neither mode changes the underlying rankings.

The closed `selection` object separates:

- `mode` and `configured`: the configured fixed cap, ratio, and optional bounds (omitted bounds
  remain `null`, not invented configuration);
- `effective_caps`: the actual cap for each source-local `file` and `symbol` population; and
- `selected_counts`: the actual number selected from each population. An empty population has
  zero selections even when its effective cap is positive.

Single-source artifacts have `scope: source`. Multi-source artifacts have `scope: per-source`;
their selection records aggregate actual counts, not a fictitious shared effective cap.
`sources[]` retains each source's selection metadata and pinned artifact. The final history
document projects these exact selections; when no ranking artifact exists, its hotspot selection
is `null`, distinct from a measured empty selection. The selected window, revision and ranking
population remain source-local.

The schema is [`../schemas/history-hotspots-v2.schema.json`](../schemas/history-hotspots-v2.schema.json).
Legacy `/1` indexes remain readable, and
[`../schemas/history-hotspots.schema.json`](../schemas/history-hotspots.schema.json) retains its
original fixed bounds; proportional outputs are not relabelled `/1` or silently clipped.
Each entry
(`appsec-review/history-hotspot/1`) has:

| Field | Content |
|---|---|
| `scope` | `file` or `symbol` |
| `identity` | `path`, `symbol_id`, `qualified_name`, `kind`, and `component_id` |
| `rank`, `tier`, `score`, `sii` | position, tier, 0–100 score, and SII identity within the scope's population |
| `metrics` | the complete scalar metric vector |
| `changes` | the newest 100 per-change records, plus `changes_truncated`; all of them are in `signals.json` |
| `fix_on_fix_events` | up to 20 file events |
| `inputs` | per-metric raw, transformed, and normalized values with weights and status, plus `missing_inputs`, `weight_coverage`, normalization bounds, constant metrics, weights, the complexity metric, the population size, and tier bounds |
| `snapshot` | the target snapshot fingerprint, the snapshot commit, and the object format |
| `source` | the path, the SHA-256 of the reviewed bytes, and the Git blob id |
| `location` | a resolvable span: the whole file (`git-blob-binding`) or the exact Tree-sitter symbol span, with byte, line, and column bounds |
| `window`, `coverage_gaps`, `authority` | the window, every named gap that affects the entry, and the prioritization-only statement |

The document also carries:

- the populations, with normalization and tier bounds;
- the rank-exclusion counts;
- the unavailable signals; and
- the `signals.json` identity.

`load_accepted_hotspots(run_root)` returns the hash-verified index. Inference and other consumers
query this bounded index, or retrieval below, and never rescan Git or the target tree.

### Retrieval

The `history` index composes source-scoped shards into the accepted run manifest. Each source's
history shard holds:

- a `history_signal` entity per file, with a whole-file `SourceLocation` (non-exact and ambiguous
  for divergent files);
- a `history_signal` entity per component;
- a `history_signal` entity per touched symbol, with its exact Tree-sitter span, named by
  `symbol_id`;
- `change` entities for each file's recent changes; and
- `hotspot` entities, one per hotspot entry, named by path or symbol id, whose payload is the full
  entry and whose location is the entry's span; and
- a `history_signal` entity per ranked change-log file (native id `changelog:<path>`, payload
  `source: changelog`). It has no location, because the path is bound by name only; consumers that
  join file signals by location therefore never mix it with a commit-derived signal.

Relations are:

- `DERIVED_FROM` from file signals to changes, and from hotspots to their signals; and
- `CONTAINS` from components to files, and from files to symbols.

Coverage rows are:

- `git-history`: history gaps only;
- `github-enrichment`;
- `line-history`, `symbol-spans`, and `fix-on-fix`;
- `history-hotspots`;
- `changelog-history`: `complete`, `partial` with its gap codes, or `unavailable` with the reason;
  and
- `pull-request-timing` and `deployment-timing`, always `unavailable`.

The shard is composed into the accepted manifest and is queryable through `find`, `search`, `trace`,
and `coverage`. For example, `find(kind="hotspot", indexes=["history"])` queries the source-local
hotspots; each source contributes at most its file cap plus its symbol cap.

## Consumers

- **Target analysis plan.** The plan reads the accepted history handoff and adds `history_priority`:
  status, history handoff hash, history identity, ranking identity (now the SII identity), and
  accepted components and files in SII rank order. Validation rejects any component or file that is
  not an exact accepted catalog identity. Without history the section is `UNAVAILABLE` with a
  reason. `history_priority.changelog` carries the change-log file ranks separately (`status`,
  `role`, `source: changelog`, `files`), under the same catalog-identity validation; a plan
  without Git history can therefore still be `AVAILABLE` there with `role: primary`.
- **Inference security review (design).** The bounded hotspot index, history coverage, and ranks
  feed the evidence map and hunt-package lead menus as context, never as message text or a search
  limit.
- **Final report.** The limitations section lists history coverage, binding status, and gaps.
- **Change-context analysis.** `job_change_context_analysis` reuses the accepted changes,
  classification, GitHub facts, raw log, binding, and hotspot ranks for review-process, sprawl,
  repair, test-churn, ownership, and function-level signals; see
  [`change-context-analysis.md`](change-context-analysis.md).
- **Review prioritization.** `job_review_prioritization` uses accepted file and symbol SII scores
  as history features. See
  [`review-prioritization.md`](review-prioritization.md).

## Central TOML

All values below are the defaults in `appsec-review.toml`. `settings.py` parses them into a frozen
`HistorySettings` and rejects unknown keys, out-of-range bounds, and malformed tables.

```toml
[jobs.job_source_history_analysis.settings]
history_window_months = 6        # M, 1-120
hotspot_count = 10               # N, 1-100
# Optional proportional mode; omitted by default:
# proportional_ratio = 0.10      # 0 < ratio <= 1
# min_hotspots = 50              # 1-10000; default 50 in proportional mode
# max_hotspots = 2000            # 1-10000; default 2000 in proportional mode
max_changes = 20000
bulk_change_file_threshold = 500
recency_half_life_days = 90
minor_author_share = 0.05
young_line_days = 30
co_change_top_k = 10
co_change_min_support = 3
blame_max_files = 250000
blame_max_file_bytes = 1048576
ranking_top_n = 200
fix_labels = ["bug", "fix", "regression"]
security_labels = ["security", "vulnerability"]

[jobs.job_source_history_analysis.settings.fix_on_fix]
interval_days = 30               # 14-30

[jobs.job_source_history_analysis.settings.line_history]
max_files = 250000
max_file_bytes = 1048576

[jobs.job_source_history_analysis.settings.symbols]
enabled = true
max_files = 250000
max_file_bytes = 1048576
max_nodes_per_file = 200000

[jobs.job_source_history_analysis.settings.sii]
complexity_metric = "cyclomatic" # or "cognitive"
tier_1_share = 0.05
tier_2_share = 0.15

[jobs.job_source_history_analysis.settings.sii.weights]
relative_churn = 0.35
revision_frequency = 0.25
author_entropy = 0.15
complexity = 0.25

[jobs.job_source_history_analysis.settings.filters]
generated = ["**/generated/**", "*.pb.go", "*_pb2.py", "*.min.js", ...]
lockfile = ["package-lock.json", "yarn.lock", "Cargo.lock", "go.sum", "*.lock", ...]
fixture = ["**/fixtures/**", "**/testdata/**", "*.snap", ...]
documentation = ["*.md", "*.rst", "*.txt", "docs/**", ...]
vendored = ["**/vendor/**", "**/third_party/**", "**/node_modules/**"]
test = ["**/tests/**", "test_*", "*_test.*", "*.spec.*", ...]
formatting_balance_tolerance = 0.1

[jobs.job_source_history_analysis.settings.git]
enabled = true

[jobs.job_source_history_analysis.settings.changelog]
enabled = true
max_files = 2048             # 1-10000 change logs per source
max_file_bytes = 16777216    # 1024-68719476736; the rest of a larger file is a gap
max_entries = 100000         # 1-1000000 per file
max_line_bytes = 4096        # 64-65536; a longer line is never interpreted
max_paths_per_entry = 2000   # 1-100000

[jobs.job_source_history_analysis.settings.github]
enabled = "auto"             # false denies enrichment
api_base = "https://api.github.com"
repository = ""              # optional owner/name override for a single source
token_env = "GITHUB_TOKEN"
max_requests = 2000
timeout_seconds = 30
```

Topology:

| Step | Tasks |
|---|---|
| `resolve_sources` | `resolve_history_source`, `bind_snapshot` |
| `acquire` | `git_history`, `normalize_changes`, `github_enrichment`, `changelog_history` |
| `analyze` | `classify_changes`, `compute_signals`, `blame_age`, `co_change`, `line_history`, `symbol_spans`, `fix_on_fix`, `symbol_signals`, `rank` |
| `publish` | `index_history`, `publish_handoff` |

Validation rejects:

- unknown keys and out-of-range bounds;
- a fix-on-fix interval outside 14–30 days;
- SII weights that do not name exactly the four metrics, are negative, or are all zero;
- an unknown complexity metric;
- tier shares that leave no Tier 3;
- filter patterns that are absolute or contain empty or dot segments;
- malformed label lists;
- a `changelog` table with a missing or unknown key, a non-boolean `enabled`, or a bound outside
  its range; and
- for GitHub `"auto"` or `true`, a non-HTTPS API base, user information in that URL, a malformed
  nonempty `owner/name` override, or a `token_env` that is not an environment-variable name.

The runtime identity covers the catalog entries for `tool-git` and `tool-tree-sitter`.

## Gap and decision taxonomy

These are payload reasons and source/area dispositions, not a list of distinct canonical gap
codes. Legacy text becomes `producer_reported_gap` with `retryable=False`; explicit `GAP`
dispositions add separate retry accounting. Change-log records use the typed codes shown below
and default to `retryable=False`, including parser failures. False is not an advisory waiver.
Read the verified outcomes and the [canonical gap explanation](../operations/job_source_history_analysis.md#gaps)
before interpreting an accepted partial result.

| Reason | Decision | Meaning |
|---|---|---|
| `no_git_metadata`, `no_commits` | `SKIPPED_NA` | Git does not apply |
| `git_history_disabled`, `github_enrichment_disabled` | `SKIPPED_POLICY` | turned off by configuration |
| `history_source_outside_target` | `GAP` | gitfile or `.git` symlink escapes the target |
| `linked_worktree_not_supported`, `unsupported_ref_storage`, `unsupported_object_format`, `shallow_file_invalid` | `GAP` | repository layout not supported |
| `partial_clone_objects_missing`, `alternates_unresolvable` | `GAP` | objects unreadable offline |
| `history_not_of_snapshot` | `GAP` | the selected source tree does not describe the reviewed files |
| `working_tree_divergent`, `untracked_path` | `GAP` | some file attribution unavailable or non-exact |
| `tree_listing_truncated` | `GAP` | tree listing exceeded the output bound |
| `git_tree_unparseable`, `git_log_unparseable` | `GAP` | Git's output could not be read as expected; no history for this source |
| `commit_date_unreadable:<commit>` | `GAP` | Git can't read the commit's date; the commit is left out of the window, the changes, the authorship counts and the fix chains |
| `commit_date_out_of_range` | `GAP` | a commit claims a date outside the calendar's years; it was moved to the nearest date |
| `submodule_history_not_followed` | `GAP` | gitlinks present (see TODO) |
| `shallow_history`, `history_window_truncated` | `GAP` | ancestry ends inside the window |
| `message_stream_misaligned` | `GAP` | message classification incomplete |
| `blame_bound_reached`, `blame_execution_failed` | `GAP` | young-line share incomplete |
| `blame_skipped:no_dated_commit` | `GAP` | no walked commit has a readable date, so there is no young-line share |
| `git_execution_failed:<command>` | `GAP`, retriable | the Git container did not complete |
| `github_rate_limited` | `GAP`, retriable | enrichment throttled |
| `github_request_budget_exhausted`, `github_commit_pulls_unavailable`, `github_snapshot_commit_not_found`, `github_permission_denied` | `GAP` | enrichment incomplete |
| `line_history_bound_reached`, `line_history_file_too_large`, `line_history_truncated`, `line_history_unparseable` | `GAP` | per-file line regions unavailable; fix-on-fix and symbol attribution for that file are undetermined |
| `line_history:git_execution_failed` | `GAP`, retriable | a per-file line-history execution failed |
| `symbol_spans_disabled` | `GAP` (policy) | `symbols.enabled = false`; complexity and symbol signals are missing |
| `symbol_language_unsupported`, `symbol_file_too_large`, `symbol_spans_bound_reached`, `symbol_file_truncated`, `tree_sitter_omitted_file` | `GAP` | no symbol spans or complexity for some ranked files |
| `tree_sitter_unavailable`, `tree_sitter_execution_failed` | `GAP`, retriable | the Tree-sitter image is missing or did not complete |
| `parse_errors_present`, `parse_errors_in_span`, `node_limit_reached`, `preprocessor_branches_not_counted` | `GAP` | complexity counts are incomplete |
| `fix_on_fix_undetermined` | `GAP` | at least one candidate fix pair could not be matched or ruled out |
| `symbol_attribution_incomplete` | `GAP` | some changes could not be mapped to snapshot symbols |
| `no_changelog_files` | `SKIPPED_NA` | the source's accepted inventory lists no change-log file |
| `changelog_history_disabled` | `SKIPPED_POLICY` | `changelog.enabled = false` |
| `changelog_excluded_from_inventory` | `GAP` (`input_unavailable`) | the catalog left a change-log file out of the inventory; the reason is in the record |
| `changelog_file_bound_reached`, `changelog_bytes_truncated`, `changelog_entry_bound_reached`, `changelog_entry_paths_truncated`, `changelog_line_too_long`, `changelog_message_truncated` | `GAP` (`truncated`) | a `changelog` bound was reached; the record counts the files, bytes, lines or entries not parsed or not fully classified |
| `changelog_unreadable` | `GAP` (`input_unavailable`) | an accepted change log could not be read; the record names the error type |
| `changelog_parser_failed`, `changelog_unit_failed` | `GAP` (`producer_failed`) | a failure contained to one file or one source lane; the record names the exception type only |
| `changelog_format_unrecognized`, `changelog_mixed_format`, `changelog_unparsed_lines` | `GAP` (`parser_error`) | no recognised entry, or lines the detected format cannot place; the record counts the lines |
| `changelog_paths_unbound` | `GAP` (`location_unresolved`) | named paths that are ambiguous, unmatched or invalid against the accepted catalog |
| `pr_timing_not_acquired`, `deployment_timing_not_acquired` | unavailable signal | never inferred from commit timestamps |
| `replace_refs_ignored`, `grafts_ignored`, `config_includes_ignored`, `mainline_not_found_using_head`, `head_unresolved_using_mainline`, `timestamp_anomaly:<n>` | observation | recorded, never honoured |

File names in Git are bytes. A name that is not UTF-8 is stored as `//bytes/` plus the name with its odd bytes
written as `\xNN` (and a backslash doubled), so it can be turned back and never matches a reviewed file by accident.

A repository can't stop the review through its history: the job only supplies ranking signals. If it fails twice, the
review goes on without the history and the final report says so.

Each of the following is a hard failure that blocks publication instead of creating a gap:

- changed accepted target bytes;
- a history that changed during the run;
- an artifact hash or path mismatch; and
- a corrupt manifest.

## Perforce design (planned)

Perforce will be a second source behind the same signals, ranking, shard, and plan contract:

- **History file first.** An exporter runs beforehand on a host that already has a Perforce login and
  writes a private, hash-pinned history file. The review reads that file and needs no network, `p4`
  client or credentials. The exporter never logs in and never prompts; an expired login is a named gap.
- **Read-only.** The exporter uses the closed query runner in
  `src/appsec_review/source_control/p4_readonly.py`, which target acquisition already uses. Each
  query is a typed method with a fixed argument list, and a command outside the list is refused
  before a process starts. Nothing in it can change a server or a workspace.
- **Output format.** The exporter reads `p4 -G` output with its own strict reader and falls back to
  `p4 -ztag` text. It does not use `-Mj`: clients older than about 2020.1 accept that option, exit
  with code 0 and print ordinary tagged text, so neither the exit code nor the option proves the
  format. The runner checks the format of the output itself.
- **Bounds.** The window ends at the reviewed revision and is about three months by default. Later
  exports read only what is new. Reaching a limit on changes, files or bytes is a named gap.
- **Binding.** Each reviewed file is compared with a recorded revision, by the workspace's own record
  or by content, with line endings normalized by file type. Keyword-expanded files, purged
  revisions, and paths hidden by protections are per-path gaps.
- **Later changes.** Changes submitted after the reviewed revision are kept apart from the reviewed
  history and are never ranked with it.
- **Signals.** `describe -ds` supplies churn, `p4 fixes` supplies exact fix classification, and
  bounded integration following finds the change that first made an edit.
- **Identity probe.** The probe inputs extend to the history file's hash.
- **Server mode.** Querying a server during a review is not planned until it is requested.

## Implementation status

1. **Done:**
   - local Git resolution and binding, and the hardened `tool-git` image;
   - the calendar-month window and separate added, deleted, and relative churn;
   - ownership with entropy, classification with formatting, reverts, co-change, and blame age;
   - path and change exclusions;
   - line-region history and fix-on-fix matching;
   - Tree-sitter function-level signals and cyclomatic and cognitive complexity;
   - the SII with tiers, and the bounded hotspot index;
   - the `history` shard, the plan's `history_priority`, the runtime input-identity probe, and
     GitHub enrichment;
   - change-log files as a separately labelled history source (T-097).
2. **TODO (T-027):** Perforce history from an exported file.
3. **TODO:** submodules as independent sources.
4. **TODO:**
   - exact OSV fix-commit matching;
   - subject indexing after gitleaks redaction;
   - following function renames across history;
   - recursion in cognitive complexity;
   - live grammar probes for the complexity node-type table; and
   - a `query_history` tool if consumers need one.
   Function-level change signals from Tree-sitter spans are also implemented by
   `job_change_context_analysis`.
