---
title: "Wave 1 review operations"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: ["job_image_pin_verification", "job_independent_review_club", "job_owasp_control_assessment", "job_target_catalog", "job_third_party_data_sync"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Wave 1 review operations

The direct CLI (`GraphRunner`, `max_workers = 4` parallel ready-DAG dispatch by default, including
`appsec-review start` and zero-ceremony `appsec-review quick-review`) and Dagster share the
application-owned immutable directory lifecycle (`appsec-review/immutable-directory/1`), first-class
Python `Artifact` contracts (`src/appsec_review/jobs/artifacts.py`), enabled review topology, run
metadata (`runs/<run_id>/run.json`, `appsec-review/run-metadata/1`), and atomic `current` instance
outputs (`runs/<run_id>/jobs/<job_id>/<instance>/current/{status.json,gaps.jsonl,out/<artifact_name>/}`).
Both surfaces schedule independent ready branches concurrently under their configured worker/pool caps.

The direct `start`, `plan-resume`, and `resume` commands derive their order from
[`orchestration.topology`](../../src/appsec_review/orchestration/topology.py), not a second
hand-maintained job list. The [generated inventory](../generated/inventory.json) and
[canonical job pages](README.md) expose current declarations and dependencies. Enabled graph
jobs, standalone maintenance and internal build transactions retain distinct dispatch classes.

Both surfaces verify in `image_pin_verification`, after the model gate and before intake, that every
enabled non-manual catalog image and enabled job/reporting image reference resolves locally to
its pin. Explicitly referenced manual images and declared CodeQL build/runtime IDs are checked too;
any missing required image or moved tag fails the run (see
[`image-pin-verification.md`](image-pin-verification.md)). This readiness gate never builds an image;
separately commissioned build paths can request bounded derived images. Setting
`jobs.job_image_pin_verification.settings.enabled = false` removes that step from both graphs.

The default-enabled [static environment producer](build-environment-analysis.md) also appears
between catalog and planner in `project_build_review`. Disabling it preserves the catalog barrier.
Expected current evidence cannot be treated as optional; trusted standalone planning explicitly
records domain availability `NOT_RUN` when that producer was deliberately not scheduled; this
does not add a word to the canonical producer-status vocabulary.

Both surfaces then run `target_acquisition`. For `start --system <id>` (Dagster:
`APPSEC_REVIEW_SYSTEM=<id>`) it acquires or re-verifies every component of the configured system in
parallel into `targets/<system>/` and intake reviews that composed root; otherwise it records
`NOT_REQUESTED` (see [`target-acquisition.md`](target-acquisition.md)).

The direct graph is derived from the same topology as Dagster's `wave1_review`, so it includes CI
configuration analysis, post-build security assessment, OWASP control assessment and security
tagging; `third_party_data_sync` runs separately (`appsec-review
run job_third_party_data_sync`). Both surfaces run change-context analysis after Tree-sitter AST
production, review prioritization after CodeQL, review-package assembly after data indexing, and
document issue analysis after package assembly. Dagster's
`wave1_review` runs the independent branches concurrently. The CLI does too: it starts every job whose
inputs are ready, up to four at a time by default.
The report and enabled standalone OpenVEX export are post-gate graph peers; the report consumes
the gate, not the export. The gate and report are described in
[`final-report.md`](final-report.md). At integration `b702eb7`, enabled completion producers all
precede one final gate. New configurations enable compile-only PoC, confirmed-only planning,
bounded nonexecuting validation and protected dossiers; disabled optional jobs are omitted and
old frozen configurations are not rewritten. Validation requires enabled planning. Dagster lets
PoC/planning/validation/dossiers depend on their enabled producers before the gate, rather than
running a second gate or creating a gate-to-PoC cycle. Its dependency graph is assembled from the registered,
configured jobs and is summarized in [`../../deploy/dagster/README.md`](../../deploy/dagster/README.md).

**Acceptance boundary:** final `dd9c9ad` aligned review `/3`, pre-gate PoC/gate/report `/2` (the
report is `/4` now),
immutable protected outputs, exact capability/snapshot binding and chain/base completeness isolation.
The owner-verified [seeded PDF sample](dossier-publication.md#verified-seeded-sample) is retained;
the historical owner `039b24e4` all-lane check separately passes with offline
model/compiler/renderer boundary doubles. Its bounded result is not live reproduction,
full-repository clean acceptance or authorization for a new current-main review. Do not infer
operational readiness from graph construction, new defaults or isolated unit coverage.
See [remediation](remediation.md), [dossier publication](dossier-publication.md) and the
[acceptance ledger](../reviews/evidence-completion-documentation-inventory.md#acceptance-ledger).
The shared enabled direct/Dagster OWASP chain is **prioritization → code graph → security tagging/tag cloud →
OWASP → review data indexing → package assembly → hunt and red/blue/independent verification**,
with accepted source/component/build/static evidence also feeding OWASP. Tagging and prioritization
do not wait for OWASP; their accepted products are bounded routing/context, never control proof.
OWASP is enabled by default with `mode = "assessment"` in all shipped profiles. Assessment uses configured worker
inference plus a fresh blinded reviewer; qualification must be explicitly selected with both
profiles disabled and is never production-eligible. See
[`owasp-control-assessment.md`](owasp-control-assessment.md).

In parallel with SAST-dependent package assembly, `job_independent_review_club` (enabled by
default via `jobs.job_independent_review_club.settings.enabled = true`) runs after
`job_review_data_indexing` and its declared non-SAST dissection producers and upstream of
`job_inference_security_review` ([`independent-review-club.md`](independent-review-club.md)).
It consumes zero SAST/scanner alert handoffs, feeds blinded `verifier_handoffs`
(`appsec-review/independent-club-verifier-handoff/1`) into `job_inference_security_review`, and
supplies `autonomous_followup_ledger` (`appsec-review/independent-club-followup-ledger/1`) to
`job_final_publication_gate`.

Direct `start`, `resume`, and `plan-resume` select this chain through the normal enabled-job filter.
`resume`/`plan-resume --restart-from-job` (`--force-from` alias) accept either tagging or OWASP when
enabled and reject either when disabled. Set `jobs.job_owasp_control_assessment.settings.enabled = false`
before freezing a run to opt out. Shared chain ordering does not add standalone third-party sync to
the direct graph.

The direct graph includes the engineering-signal producers and the code-graph normalizer. Its
topological order is fixed, so resume plans are the same each time; running next to another job does
not widen a job's declared `Job.consumes` `Artifact` inputs (`src/appsec_review/jobs/artifacts.py`). In particular, coverage and profile
ingestion consume declared catalog/build/artifact outputs; Clang consumes declared C/C++ build and
scope outputs; dependency intelligence consumes declared catalog, build, artifact, and evidence
outputs; and code-graph indexing consumes `CODEQL_GRAPH_EXPORT` plus its declared cross-check
`Artifact` inputs. Both surfaces apply the `Artifact`-derived dependency barriers (`{a.job for a in
job.consumes}`) when their branches are enabled; scheduling alone grants no additional input access.

On both surfaces, `target_catalog.retrieval_indexes.build_target_documents` starts after
`target_catalog.repository_discovery.partition_repository`. It selects Markdown design and threat
documents, materialized OpenAPI JSON, Postman collections, and unit-test source from that
inventory. The resulting `documents` shard is published under
`jobs/job_target_catalog/default/current/out/` and carried into review-data indexing. The bounds
live in `[jobs.job_target_catalog.settings]`.
Postman `*.postman_environment.json` exports remain in the source inventory but are not selected
as collections: environment variables declare no requests. Malformed selected collections still
produce explicit parse gaps. Collection request spans resolve by JSON member path, including
inline/compact URL objects and string URLs; repeated requests retain distinct identities even on
the same source line. Ambiguous duplicate JSON keys and exceeded parsing bounds remain parse gaps.

In both surfaces, each job instance's `current/status.json` (`appsec-review/instance-status/1`),
`current/gaps.jsonl`, and read-only `current/out/<artifact_name>/` tree under
`runs/<run_id>/jobs/<job_id>/<instance>/` form the checkpoint of record; Dagster metadata links to
it without replacing it. Target content, target guidance, configuration values, and generated
evidence are data and cannot change worker authority or execution policy.

From the repository root, with the package installed (or `PYTHONPATH=src` during development):

```powershell
appsec-review start --target targets/appsec-multi-vuln
appsec-review plan-resume --run-id 2026-10-08-0001 --target targets/appsec-multi-vuln
appsec-review resume --run-id 2026-10-08-0001 --target targets/appsec-multi-vuln
appsec-review resume --run-id 2026-10-08-0001 --target targets/appsec-multi-vuln --restart-from-job job_target_catalog
```

`plan-resume` is read-only: it inspects `runs/<run_id>/run.json` (`appsec-review/run-metadata/1`)
and `jobs/<job_id>/*/current/status.json` (`appsec-review/instance-status/1`) to explain `REUSE`
and `RUN` decisions. Upstream of `--restart-from-job`, reusable `current` symlinks (`SUCCEEDED`,
`COMPLETED_WITH_GAPS`, `NOT_APPLICABLE`) with matching `config_sha256` and `source_fingerprint` are
preserved; at `--restart-from-job` and its transitive DAG descendants (`Job.consumes` /
`schedule_after`), `resume` unlinks `current` symlinks while keeping historical `attempt_0001`,
`attempt_0002`, ... directories intact for forensics before executing fresh `attempt_NNNN/`
directories.
Source history analysis also recomputes its declared history identity over selected repository
roots and Git metadata/configuration. That identity can change even when worktree bytes do not;
it is separate from the ordinary source snapshot.
Failed and interrupted attempts remain untouched in their `attempt_NNNN/` directories; only a
validated terminal completion atomically swaps the `current` symlink.

Read the global log without `jq`:

```powershell
appsec-review logs --run-id 2026-10-08-0001
appsec-review logs --run-id 2026-10-08-0001 --job job_target_catalog --level ERROR --raw
appsec-review logs --run-id 2026-10-08-0001 --follow
```

The writer repairs a torn final JSONL record before appending the next record. A missing log prints
no records. If a resume reports that its claim lock is held, another application process owns that
run; wait for it to finish or investigate that process rather than deleting run state.

Guarded scripts for starting and stopping the stack, launching, watching and ending a review, and
cleaning test state are described in [`operator-scripts.md`](operator-scripts.md).

For Dagster, start the documented stack in `deploy/dagster/README.md`, set
`APPSEC_REVIEW_TARGET` when the target is not the default acceptance target, and launch
`wave1_review`. Dagster exposes each application's intake, catalog, analysis, producer,
normalization, indexing, manifest, and publication units as nodes. Scanner timeout, OOM, nonzero
exit, unavailable image/prerequisite, missing
output, or parser incompatibility can be published as bounded producer dispositions and coverage
gaps when that producer's contract permits continuation. This is not a blanket conversion of
every failure into a successful node; required-input admission and hard execution failures still
stop the affected job. The review may end `COMPLETED_WITH_GAPS`.
Configuration corruption, unsafe paths, changed handoffs, receipt persistence/locking failures,
artifact hash mismatch, invalid manifests, and index corruption fail the Dagster run.

```powershell
$dagsterRunId = [guid]::NewGuid().ToString()
docker compose --env-file deploy/dagster/.env -f deploy/dagster/compose.yaml exec -T webserver dagster job launch -w /opt/dagster/home/workspace.yaml -l appsec_review -j wave1_review --run-id $dagsterRunId
python deploy/dagster/bin/verify.py --run-id $dagsterRunId
```

To resume an existing application run through Dagster, launch with `scripts/review-start.sh --run-id
<application-run-id>` (or `--tags '{"appsec/application_run_id":"<application-run-id>"}'`). A
resumed launch preserves existing `attempt_NNNN/` directories, reuses intact upstream
`jobs/<job_id>/<instance>/current` instances, and writes a fresh `INDEX_MANIFEST`
(`appsec-review/retrieval-manifest/2`) when indexing reruns. Passing `--restart-from-job <job_id>`
unlinks `current` at `<job_id>` and its transitive DAG descendants without rerunning independent
upstream branches.

The configured Checkov adapter is bounded to typed Terraform/HCL, Dockerfile names (`Dockerfile`, `Dockerfile.*`,
`*.dockerfile`, `Containerfile*`), structurally recognized GitHub Actions workflows, and
structurally recognized CloudFormation templates (see bounded selection in
[`static-analysis.md`](static-analysis.md)). Arbitrary YAML is
not IaC merely by extension. Unsupported Checkov families are named gaps. Hadolint, Trivy, Checkov,
and Zizmor retain separate producer scopes and shard identities so overlapping coverage is visible.

Derive operational metrics without mutating authoritative counters:

```powershell
appsec-review metrics --run-id 2026-10-08-0001
```
