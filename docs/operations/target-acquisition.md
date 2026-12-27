---
title: "Target acquisition"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_image_pin_verification", "job_model_connectivity", "job_review_intake", "job_target_acquisition", "job_target_catalog"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Target acquisition

A review **system** is composed of one or more **components**, because one reviewed system can live
in more than one source-control system (a Git service plus a Perforce engine, or a Gerrit change
plus the Git library it builds against). Each component is acquired from a pinned source into
`targets/<system>/<component>/`, and the review reads the composed `targets/<system>/` root once.

| Kind | Source | Pinned identity |
|---|---|---|
| `git` (default) | Git repository (https, ssh) with submodules followed recursively | commit, tree, and every submodule's gitlink commit and tree |
| `perforce` | Perforce depot path, read with `p4 print` (no client workspace) | submitted changelist, effective change, per-file revision, MD5 check, and SHA-256 |
| `review_export` | GitLab merge request, Gerrit change, or Azure DevOps pull request | reviewed head revision plus Gerrit patch set or Azure DevOps iteration; Git checkout of that revision |

Acquisition only ever creates checkouts. A component whose checkout and record both exist is
re-verified read-only; a component directory without its record, or a `targets/<system>` directory
that acquisition did not create, is `REFUSED`. It never pulls, edits, or replaces an existing
checkout. To acquire a component again, delete `targets/<system>/<component>/` together with
`data/target-acquisitions/<system>/components/<component>/` yourself.

Two entry points share one engine (`acquire_system`):

- **In a review run:** `appsec-review start --system <id>` (or `APPSEC_REVIEW_SYSTEM=<id>` for
  Dagster and other drivers). The `job_target_acquisition` gate acquires the components before
  `job_review_intake`, and discovery runs once over the composed root. See
  [In a review run](#in-a-review-run).
- **Stand-alone:** `appsec-review acquire-target`. See [Run](#run).

Implementation: `src/appsec_review/target_acquisition/` and
`src/appsec_review/jobs/job_target_acquisition/`. Configuration:
`src/appsec_review/config/target_acquisition.py`. Current test selectors are maintained on the
[canonical job page](job_target_acquisition.md#test-selection). Fixture coverage uses local Git
repositories, fake Perforce and loopback review-API servers rather than live provider services;
loopback HTTP is still network use.

```mermaid
flowchart LR
  S["start --system storefront"] --> M[job_model_connectivity] --> P[job_image_pin_verification]
  P --> A[job_target_acquisition]
  A -->|"worker pool (max_parallel_components)"| C1["targets/storefront/service (git)"]
  A --> C2["targets/storefront/engine (perforce)"]
  A --> C3["targets/storefront/web-mr-42 (review_export)"]
  C1 & C2 & C3 --> R["targets/storefront (composed root)"]
  R --> F["fingerprint once"] --> I[job_review_intake] --> D["job_target_catalog and discovery"]
```

## Configure

Systems live in the central `[target_acquisition]` table of `appsec-review.toml`. That table holds
the bounds, the executables, and `max_parallel_components` (how many components of one system are
acquired at once, 1 to 64, default 4). Every key is validated; unknown keys, duplicate system ids,
and duplicate component ids within a system are refused. `kind` defaults to `"git"`.

```toml
[[target_acquisition.systems]]
id = "storefront"

[[target_acquisition.systems.components]]
id = "service"                     # kind = "git" is the default
url = "https://git.example.com/team/service.git"
commit = "0123456789abcdef0123456789abcdef01234567"
submodules = "recursive"           # or "none": each gitlink is then a named gap
fetch_refs = []                    # extra refs/... to fetch when the commit is not on a branch or tag

[[target_acquisition.systems.components]]
id = "engine"
kind = "perforce"
port = "ssl:perforce.example.com:1666"
trust_fingerprint = "AB:CD:..."    # required for ssl ports; pinned with `p4 trust -i`
depot_path = "//depot/engine/main/..."
changelist = 123456                # must be a submitted change
user_env = "P4USER"
ticket_env = "P4_TICKET"           # optional; passed only as P4PASSWD in the p4 environment

[[target_acquisition.systems.components]]
id = "web-mr-42"
kind = "review_export"
provider = "gitlab"                # gitlab | gerrit (patchset) | azure_devops (repository, iteration)
source = "api"                     # or "bundle" with bundle_path and bundle_sha256
api_url = "https://gitlab.example.com"
project = "team/web"
change = 42
revision = "<reviewed head commit>"
clone_url = "https://gitlab.example.com/team/web.git"
token_env = "GITLAB_TOKEN"         # Gerrit also needs username_env (HTTP password auth)
```

A single-repository review is a system with one component.

Credentials never appear in the configuration, a manifest, a failure record, or a log:

- Git URLs with user information are refused. Use the operator's Git credential helper or ssh
  agent instead.
- Perforce tickets and review-API tokens are read from the environment variables a component names.
  A missing variable is `REFUSED`.
- Every record is checked for each secret value before it is published. Process output is scrubbed.

## In a review run

```bash
appsec-review start --system storefront
appsec-review plan-resume --run-id <run> --system storefront
appsec-review resume --run-id <run> --system storefront
```

`--system` and `--target` are mutually exclusive. With `--system`, the gates up to and including
`job_target_acquisition` run before the target exists. The gate acquires every component
concurrently, or re-verifies those already acquired, and writes the system manifest. Only then is
the composed `targets/<system>` root fingerprinted and the remaining jobs planned and run against
it, so intake, cataloging and discovery each run once over all components. The gate always runs
again on resume, so a resumed run re-verifies the components but never fetches into or edits them.
Downstream reuse also requires unchanged accepted inputs and source-history identities; an unchanged
composed tree alone does not establish that the Git metadata is unchanged.

There is no second source-history wiring step. After intake and cataloging, history discovers
eligible sources from the accepted system and component manifests, analyzes each available Git or
review-export checkout at its pinned acquired revision, and maps its paths back under the composed
root. The system root itself need not contain `.git`. Unsupported history sources, including
Perforce, remain named gaps; they do not prevent analysis of the available Git components.
See [source-history operations](source-history-analysis.md) for credentials, policy opt-outs,
revision binding, and coverage.

The gate records `target-acquisition-plan.json`, `target-acquisition-result.json` (per-component
status, action, acquisition id and manifest hash) and a hash-checked copy of the system manifest
(`system-manifest.json`) in its attempt directory. A failed component is a named gap and the gate
can publish partial acquisition when another component is available; this does not establish
that downstream review jobs will complete. When no component is available, the gate fails the run. Without a requested
system (a `--target` run) the gate records `NOT_REQUESTED` and changes nothing.
`jobs.job_target_acquisition.settings.enabled = false` removes the gate from every graph, and
`--system` is then refused.

The [generated dataset contract](job_target_acquisition.md#published-dataset-declarations)
distinguishes the plan, result, optional exact-byte system-manifest copy and final handoff.
The plan/result/final payload schema is `appsec-review/target-acquisition-job/2`; the copied
system manifest keeps `appsec-review/target-system-acquisition/1`. This declaration split
changes accounting, not payload writers or intake's external schemas, and grants no new
consumer read authority for those internal artifacts.

## Run

```bash
appsec-review acquire-target                                            # every configured system
appsec-review acquire-target --system storefront                        # one system, all components
appsec-review acquire-target --system storefront --component engine     # selected components
appsec-review acquire-target --system storefront --verify-only          # read-only re-check
```

These are acquisition selectors, not additional history-wiring options. `--system` repeats;
`--component` repeats and needs exactly one `--system`. `--verify-only` checks
every component and the composed tree against the system manifest and writes nothing; it cannot be
combined with `--component`. The command
prints one JSON result per system, with a `components` entry per component. Exit codes:

- `0`: every system is `COMPLETE` or `VERIFIED` with no gaps.
- `2`: at least one system is `PARTIAL`, and none failed.
- `1`: any system is `REFUSED`, `FAILED`, or `MISMATCH`.

## What is written

`targets/<system>/<component>/` holds the materialized source. For `git` and `review_export`
components it keeps the `.git` directory, which source-history and change-context analysis read.

`data/target-acquisitions/<system>/` (ignored by Git) holds:

| File | Content |
|---|---|
| `manifest.json` | `appsec-review/target-system-acquisition/1`: the system spec, each available component's acquisition id, manifest hash, tree hash and pinned identity, `identity_sha256`, the raw fingerprint of the composed `targets/<system>` tree (the same `sha256-bounded-tree-v1` value intake computes), `status` (`COMPLETE`/`PARTIAL`/`FAILED`), `gaps` prefixed with the component id, and per-component acquisition status and failure record. Holds only what identifies the acquired system: rewritten atomically only when that content changes, so re-verifying an unchanged system leaves its bytes (and intake's input identity) alone |
| `verification.json` | `appsec-review/target-system-verification/1`: what the latest acquisition pass did — `completed_at`, the system status it observed, and each component's `status` and `action` (`acquired` or `verified`) — bound to the manifest by `manifest_sha256`. Rewritten on every pass |
| `components/<component>/manifest.json` | `appsec-review/target-acquisition/1`: credential-free spec, pinned `identity` and `identity_sha256`, the component tree fingerprint, inspection counts, `status`, `gaps`, artifact hashes, tool versions, and the authority statement |
| `components/<component>/perforce-files.json` | per-file depot path, revision, change, type, size, SHA-256, and whether the server MD5 was verified |
| `components/<component>/review-export-bundle.json` | the exact provider responses, reusable offline as a `source = "bundle"` input |
| `components/<component>/review-records.json` | `appsec-review/review-records/1`, the change-context review export |
| `components/<component>/changed-paths.json`, `change.diff` | base-to-head paths and binary-safe patch for the reviewed revision |

A failed or refused component publishes nothing under `targets/`. Its staging directories are
removed, and a credential-free failure record is written to
`data/target-acquisitions/<system>/components/.failed/<component>-<time>.json`.

## Safety

Materialization goes through these checks:

- Content is staged in `targets/<system>/.staging-*` and inspected before an atomic rename. Inspection
  refuses symbolic links and special files, and enforces `max_files`, `max_total_bytes`,
  `max_file_bytes`, and `max_path_bytes`.
- Every source path is validated before anything is written for it. Absolute paths, `..`,
  backslashes, drive prefixes, control characters, and `.git` components are refused, and so are
  Perforce paths that collide when case-folded.
- Git runs with these settings:
  - No system configuration, and no repository hooks or templates.
  - `core.symlinks=false`: links are materialized as text, and each one is a
    `symlink_materialized_as_text` gap.
  - fsck on fetch, no LFS smudge, and no terminal prompt.
  - A protocol allow-list of https and ssh only. `ext::`, `fd::`, `git://`, and `http://` are
    refused, as are option-like URLs.
- Submodule URLs come from the pinned commit's `.gitmodules` and are checked again. Each submodule
  must check out exactly its gitlink commit. When one cannot, the result is a named gap rather than
  a failure of the whole component.
- Components are acquired in separate staging directories by a bounded thread pool; one component
  failing never removes or edits another.
- Perforce runs with these settings:
  - No `P4CONFIG` or `P4ENVIRO` file, a temporary trust and ticket file, and no client.
  - Reads only: `info`, `describe`, `changes`, `fstat`, and `print`, plus `trust -i` into the
    temporary trust file. The argument list of every call is checked against this list before a
    process starts, and command aliases are disabled.
  - The client must be 2016.1 or newer and support JSON output (`-Mj`). Older clients accept `-Mj`
    but ignore it; acquisition then fails with a message that says to install a newer client.
- Review-API requests use https only. Redirects are refused. Responses are size-bounded
  (`max_http_response_bytes`). Normalized records from every provider, including Gerrit and
  hash-pinned bundles, are capped by `max_review_commits`. Normalization retains the requested
  revision when supplied, then selects additional commit ids deterministically; missing heads are
  not invented. API pagination can already have omitted commits, which remains a coverage gap.
  Original collected responses are preserved in the bundle, not rewritten to hide omissions.
  The reported GitLab head, selected Azure DevOps iteration or selected Gerrit patchset must match
  the configured revision; otherwise the request is `REFUSED`. A selected historical Gerrit
  patchset need not equal the change's current revision.
- Review titles, descriptions, comments, and names are never copied into review records. Only typed
  fields are kept: timestamps, identifiers, and approval facts.

### Gerrit revision evidence

Gerrit patchsets are alternative revisions, not commits all merged by the same change. Each exported
record names its own head and commit timestamp. Change-level labels, submitter and merge timestamp
apply only to a record matching the reported `current_revision`. Acquiring a supported older pin
still materializes that exact revision and fetch ref; its review state is `unknown`, with unknown
approvals and merge facts, not the current patchset's facts and not a claim that it was unapproved.
Missing or invalid `current_revision` leaves those facts unknown for every retained record.
Original provider data stays in the hash-bound bundle. No historical state is reconstructed.

### Qualified diff limitations

After independent head materialization, an ordinary positive changed-path diff exit yields `change_diff_failed`
and retains the source as `PARTIAL`. Neither `changed-paths.json` nor `change.diff` is published in
that case; unavailable base commits likewise produce no diff artifacts. If only the binary patch
fails or exceeds its byte bound, the successful changed-path listing is retained but the patch is
absent. An empty successful diff is distinct from these unavailable outputs.

This does not catch or downgrade acquisition exceptions, integrity refusals, cancellation or
`ReviewStopped`; existing process/admission and publication policy still applies. It does not
establish that the base objects are healthy, or authorize execution of acquired content.
Negative subprocess return codes identify signal termination and fail the affected component even when a
command's ordinary exit status is optional. This includes base probing and both diff phases, without
requiring a previously latched global stop; no partial output from the interrupted process is used.

## Gaps

Any gap makes the acquisition `PARTIAL`. In the system manifest each component gap's path is
prefixed with the component id. Intake carries the gaps forward. A gap is never evidence that a
target is clean.

| Gap | Meaning |
|---|---|
| `symlink_materialized_as_text` | a Git symbolic link was written as a text file |
| `submodule_not_materialized` | `submodules = "none"` |
| `submodule_url_refused`, `submodule_url_missing` | the gitlink's URL is unsafe or absent |
| `submodule_checkout_failed`, `submodule_commit_mismatch` | the gitlink commit could not be checked out |
| `submodule_depth_exceeded` | nesting is deeper than `max_submodule_depth` |
| `git_lfs_object_not_fetched` | an LFS pointer was left in place |
| `perforce_digest_unverified` | keyword-expanded or Unicode file whose printed bytes cannot match the server MD5 |
| `perforce_symlink_skipped`, `perforce_revision_unavailable` | symlink type, or purged/archived revision |
| `review_approvals_unavailable`, `review_approval_times_unavailable` | approvals, or their times, are not reported by the provider |
| `review_commits_truncated`, `review_commit_ids_rejected`, `review_head_not_in_commit_list` | incomplete commit coverage |
| `review_current_revision_unavailable` | Gerrit did not supply a valid current revision; current review facts cannot be assigned |
| `review_revision_state_unavailable` | retained historical Gerrit patchsets have no revision-bound approval or merge facts |
| `review_not_merged` | open or abandoned review; merge-time metrics are unavailable |
| `change_base_unavailable`, `change_diff_failed`, `change_diff_too_large` | no reviewed diff |
| `component_acquisition_failed` | a component was `REFUSED` or `FAILED`; the rest of the system is still reviewed |
| `component_verification_failed` | an existing component no longer matches its manifest |
| `component_not_acquired` | a configured component was not selected (`--component`) and is absent |
| `unconfigured_system_entry` | `targets/<system>` contains an entry that is not a configured component |
| `target_changed_since_acquisition` | the tree a run reviewed differs from the acquired tree (added by intake or `--verify-only`) |

Focused offline regressions in
`tests/unit/job_target_acquisition/test_review_evidence.py` exercise these bounds, revision
distinctions and diff failures through the real acquisition engine, component/system manifests,
read-only reverification receipts and job control serializers. External Git/provider boundaries
are faked with inert unit data; this is not real-provider, full runner-admission, integration,
acceptance or live review validation.
`test_signal_termination.py` additionally returns inert negative subprocess results through the real
command runner, Git adapter and acquisition handlers, verifying publication refusal while preserving
ordinary positive-exit gap behavior. It starts no process and delivers no real signal.

## Use in a review

In `job_review_intake`, `fingerprint_target` finds the manifest whose `target_path` is the reviewed
target (the system manifest for `targets/<system>`, or a pre-system component manifest) and copies
it into the run as `target-acquisition.json`. It records the acquisition id, identity hash,
manifest hash, and whether the reviewed tree matches the acquired tree. The intake handoff lists
the acquisition gaps.

For a `review_export` component, its `change_context` result identifies the acquired review export
and its hash. History automatically verifies and retains those records with their component
identity; change-context's default review source consumes them. Do **not** copy each component's
export path and hash into the single change-context configuration to connect it. Explicit
`review.source = "none"` remains a deny, and `"export"` remains an operator-selected override for a
single source, not a way to assign one global export across a composed system's repositories.
See [change-context operations](change-context-analysis.md#review-records).

Source-history records retain the component's acquisition/repository identity, pinned revision,
source-relative path, and composed target path. Thus `service/src/auth.py` and
`web-mr-42/src/auth.py` remain separate evidence even when both source-relative paths are
`src/auth.py`. Discovery neither enables a new provider nor authorizes credentialed network access;
GitHub enrichment still obeys its configured endpoint, credentials, bounds, and explicit deny.

## Not covered

- Perforce history analysis, and following submodules as independent history sources, belong to
  source-history analysis (see [`../TODO.md`](../TODO.md)). Acquisition pins both identities so
  history analysis can bind to them later.
- Git LFS objects are not fetched.
- Perforce streams, shelved changes, and unsubmitted changelists are refused, not materialized.
- Components are composed under one root; per-component cataloging or build profiles are not
  inferred from the component boundary.
- Adapters were validated against recorded and fake responses, not against live GitLab, Gerrit,
  Azure DevOps, or Perforce servers.


## Tuning and whole-job recovery: `job_target_acquisition`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `[global] target_acquisition.command_timeout_seconds` | `3600` | execution | 1..172800; cross-field checks apply |
| `[global] target_acquisition.http_timeout_seconds` | `60` | execution | 1..3600; cross-field checks apply |
| `[global] target_acquisition.max_diff_bytes` | `67108864` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] target_acquisition.max_file_bytes` | `536870912` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] target_acquisition.max_files` | `1000000` | coverage | 1..50000000; cross-field checks apply |
| `[global] target_acquisition.max_http_response_bytes` | `33554432` | coverage | positive integer; exact parser/cross-field bounds† |
| `[global] target_acquisition.max_parallel_components` | `4` | execution | 1..64; cross-field checks apply |
| `[global] target_acquisition.max_review_commits` | `10000` | coverage | 1..1000000; cross-field checks apply |
| `[global] target_acquisition.max_total_bytes` | `274877906944` | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/config/target_acquisition.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `steps.selection.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acquisition.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publication.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
