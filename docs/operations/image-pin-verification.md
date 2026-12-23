---
title: "Image-pin verification and host bindings"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_image_pin_verification", "job_model_connectivity"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Image-pin verification and host bindings

The operator builds and smokes images on each review host's declared Docker daemon. Committed
configuration describes recipes: tags, versions and asset payload hashes. Observed Docker IDs and
CodeQL preinstalled runtime declarations live only in ignored `deploy/dagster/host-pins.toml`.
They are not portable between daemons or hosts, and pinning never edits tracked recipes.

<a id="host-procedure-rebuild-re-pin-reload"></a>

## Host procedure

Do not rebuild or move tags while a review uses them. `containers/build.py build` moves a pinned tag
to another image only with `--replace-pinned <id>`
([Build and validation](../../containers/README.md#build-and-validation)). After an explicitly authorized image build
and smoke, inspect and publish the local bindings:

```bash
.venv/bin/appsec-review update-image-pins
.venv/bin/appsec-review update-image-pins --write
.venv/bin/appsec-review signing sign-image --all-pinned --private-key ~/.config/appsec-review/signing/private/operator.pem
```

The updater inspects each distinct recipe tag once. By default it includes enabled **non-manual**
catalog images and configured job/reporting image references. Unreferenced manual images (such as
retired Joern/SVF tools) are not prerequisites. A manual image explicitly referenced by configuration
is still required; `--include-manual` also selects all enabled manual catalog images for inspection.
The Windows-only MSVC image is an exception to manual **Linux** catalog selection:
only an enabled [Windows profile](windows-msvc-build.md) supplies its daemon. Give its tag a
distinct name in the shared host-pin table. Pin verification and signing all pinned images use
the configured Windows context for that tag.
That opt-in does not waive missing-image checks or candidate validation. Missing or uninspectable
images refuse the entire update. The complete candidate configuration must pass the real typed loader before the host file
is atomically replaced; configuration/catalog bytes never change. An unchanged update is idempotent.
`run-readiness pin` runs these commands without a Git add or commit.

The host file has a closed schema:

```toml
schema = "appsec-review/host-pins/1"
preinstalled_runtimes = []

[images]
"audit-buildenv-cpp:local" = "sha256:<64 lowercase hex digits>"
"audit-codeql:custom-2.27.0" = "sha256:<64 lowercase hex digits>"
```

The example is illustrative, not a complete or loadable inventory. Use the updater for the complete
set. `APPSEC_REVIEW_HOST_PINS` may select another explicit file; the default is relative to the
configuration's directory. The loader's `host_pins=` argument takes precedence over that variable.
No missing binding falls back to another host's committed ID.

Declare a preinstalled CodeQL runtime only after verifying its actual source/build/runtime IDs,
effective numeric user, CodeQL/runner releases and runner source. Entries use the existing typed
CodeQL declaration fields under `[[preinstalled_runtimes]]`. A moved source does not relabel an
old runtime: conflicting declarations refuse the update. Missing declared build/runtime images
also refuse it. Remove or correct the declaration explicitly. An empty set retains the configured
`preinstalled_undeclared = "derive"` policy; it is not evidence that a runtime is installed.

Signing policy is unchanged. Image launch enforcement remains configured by
`[signing].image_enforcement`; signing images does not enable enforcement. Key provisioning and
explicit signature verification read signing policy without requiring image inventory first.
The host bindings are identity inputs, not signatures or authorization to trust an image.

## Frozen configuration

The loader applies host bindings after the runtime profile and capacity overlay, before typed
validation. Build profiles, CodeQL, dossier rendering and telemetry rendering all receive the
same tag-to-ID binding. The resolved JSON includes the host document and its hash. The runner
copies its exact bytes to `runs/<run-id>/data/configuration/host-pins.toml` and records the layer
in the configuration manifest. Intake verifies that copy against the resolved record.

Changing bindings changes the resolved configuration identity. Existing run files are never
rewritten to follow the host. A source-only repair cannot admit a configuration change; start a
fresh authorized run. This applies to the T-051 cutover itself. Preserve old run evidence rather
than importing acceptance into a differently configured run.

## The gate

`job_image_pin_verification` follows `job_model_connectivity`, before target acquisition/intake.
It always executes and does not propagate its handoff into downstream semantic identity.
Its `enabled` setting remains the existing typed Boolean.

The job reads the catalog and **frozen resolved configuration**, verifies the frozen host-pins
hash, and checks every enabled non-manual catalog image, enabled job image reference and enabled
telemetry PDF image against its bound ID. A manual catalog image is still checked when an enabled
job/report references it. For enabled CodeQL, it also checks each declared preinstalled build/runtime
image by its **exact ID**, not by a tag or a substituted host observation. The declarations must
match the frozen host document and pass their existing closed typed validation; missing or invalid
declarations fail selection. An explicitly empty declaration list is allowed and does not establish
preinstalled readiness or change the configured undeclared-runtime policy.
It runs only `docker image inspect`, through the injectable runner. It does not check compiled-query
readiness, execute tools, or replace the configured signing/launch checks.

`image-pin-plan/2` records catalog, resolved-configuration and host-pins hashes plus the selected
pins. `image-pin-verification.json` and the handoff record every expected/observed ID and status.
Success requires every selected binding to match. Missing, moved or uninspectable images fail
with `ImagePinVerificationFailed`, retained diagnostic artifacts and one retryable
`producer-gap/1` record per failing reference. Failed attempts publish no accepted handoff.
Started/completed/failed events retain pin counts or detailed failures.

## Deploying changed application code

Compose mounts the existing host-pins file read-only into each application service and refuses
to create a directory when that file is missing. Generate bindings before starting the stack.
For source/configuration changes, use `scripts/stack-restart.sh --code-location-only` (the source
reload/signing path), not an application-image rebuild. Build images only for actual tooling or
dependency changes. A CodeQL image/release or query-source change still requires the bounded
query-pack compilation documented in [CodeQL operations](codeql-analysis.md).


## Tuning and whole-job recovery: `job_image_pin_verification`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

No independent mutable job setting: this is a hash/authority verification gate.

† The [executing job/parser](../../src/appsec_review/jobs/job_image_pin_verification/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `steps.selection.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.verification.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publication.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
