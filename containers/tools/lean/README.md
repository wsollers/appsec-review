---
title: "Reusable Lean 4 formalization and proof-checking image"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Reusable Lean 4 formalization and proof-checking image

`appsec-review/tool-lean:4.37.1` packages the upstream Lean 4 (`v4.37.1`) **linux/amd64**
toolchain (`lake`, `lean`, `leanchecker`, and pre-compiled standard library `.olean`/`.ilean`
modules) together with a read-only `/opt/lean-cache/mathlib4` cache directory on the
digest-pinned Ubuntu 24.04 base (`ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3`).
Runtime invocations execute 100% offline (`--network=none`, `LAKE_NO_CACHE=true`) as non-root
user `10001:10001` with a read-only root filesystem, read-only target mount, and bounded
writable `/scratch`.

## Offline cache and executables

- `/opt/lean/bin/lake` (primary catalog executable): builds local Lake workspaces offline against
  pre-compiled `.olean` caches without contacting `elan`, GitHub, or Azure cache endpoints.
- `/opt/lean/bin/lean` (additional executable): runs single-file obligation checks with
  `-DwarningAsError=true -M 3072 -T 200000` and `#print axioms` auditing.
- `/opt/lean/bin/leanchecker` (additional executable): replays compiled `.olean` environments
  through the kernel (`lean4checker` binary when staged via [`acquire_assets.sh`](acquire_assets.sh),
  or the offline kernel-replay wrapper around `/opt/lean/bin/lean`).
- `/usr/bin/timeout` (additional executable): bounds individual replay or proof steps inside a
  container invocation.
- `/opt/lean-cache/stdlib` and `/opt/lean-cache/mathlib4`: read-only (`0555` directories,
  `0444` files) pre-compiled `.olean`/`.ilean` cache directories so review jobs never compile
  Lean standard library or Mathlib4 from source during a review run.

## Where Lean runs

The jobs that model the target's code and decide findings run Lean only on a fleet of servers, also for the
proof checker and the comparisons of models with native code. They never start a Lean container on the review
host. [`job_lean_formalization`](../../../docs/operations/job_lean_formalization.md) and
[`job_lean_finding_verification`](../../../docs/operations/job_lean_finding_verification.md) use the fleet when
one is configured and a local container otherwise.

The fleet client is a folder outside this repository that holds `fleet.py`; set
`APPSEC_REVIEW_LEAN_FLEET` to its absolute path. For Dagster, put the setting in
`deploy/dagster/.env`: `lifecycle.py` then adds
[`compose.lean-fleet.yaml`](../../../deploy/dagster/compose.lean-fleet.yaml), which mounts the client
read-only and its `spool` folder writable in the code location. Existing containers need
`lifecycle.py reload` to pick it up.

- The servers must hold the same image ID as this host's pin (or its local tag when there is no pin).
  The ID is sent with every run, so a server without that image fails the run instead of using another.
- After each run the server reports the limits Docker applied to the container. A run whose image, user,
  network, mounts, capabilities, memory, CPU, process, `/tmp` or file size limits differ from the request is
  an error. The container runs as `1000:1000` on the servers instead of `10001:10001`.
- When the setting is missing, the fleet is down, or a run gives no usable result, the outcome is
  `execution_error`. The jobs report that as a check that could not run, never as a failed proof.
- A run that prints more than the server accepts is stopped there. Its outcome is `oom`, a limit that was
  reached, and the receipt's fleet status is `output_limit`.
- The proof checker runs code that a proof brought along. Its containers stop every process that is left and
  delete links, pipes and unreadable files before their folder is sent back, and no file may exceed 256 MiB.
- `APPSEC_REVIEW_LEAN_CONTAINERS` limits how many Lean containers one machine has on the fleet at once.
- Stopping or killing the review cancels its run on the server.
- `execution.json` receipts gain a `fleet` block with the server, its status, the attempt count, the applied limits
  and the hash of the client.

## Runtime resource caps vs. central catalog policy

Catalog validation in `containers/build.py` and `appsec_review.container_runtime.catalog` requires
every enabled tool manifest ([`tool.toml`](tool.toml)) to match the baseline scanner policy in
[`containers/runtime-policy.toml`](../../runtime-policy.toml):

- `network = "none"`, `user = "10001:10001"`, `memory = "1g"`, `cpus = "2"`,
  `pids_limit = 256`, `timeout_seconds = 600`, `output_bytes = 16777216`.

At job runtime, [`LeanContainerRunner`](../../../src/appsec_review/lean/runner.py) overrides the
per-invocation container memory envelope through `ExecutionRequest(memory="4g", memory_swap="4g")`
while preserving all isolation invariants (`--network none`, `--read-only`, `--cap-drop ALL`,
`--security-opt no-new-privileges`, `--pids-limit 256`, `/tmp` tmpfs) and enforcing:

- `--cpus 2` (`--cpus=2.0`) and `LEAN_NUM_THREADS=2`
- `--memory 4g` and `--memory-swap 4g` (zero swap thrashing)
- Lean internal memory cap `-M 3072` (3072 MiB) and deterministic heartbeat bound `-T 200000`
- `-DwarningAsError=true` and `LAKE_NO_CACHE=true`
- `workers = 2` across Lean verification jobs (`<= 4` total cores on shared hosts)

## Manual provisioning and host pinning (`manual = true`)

`tool-lean` is registered in [`containers/catalog.toml`](../../catalog.toml) with `state = "enabled"`
and `manual = true`:

- `containers/build.py build --all` and `job_image_pin_verification` skip `tool-lean` by default so
  hosts that have not yet provisioned the Lean image are never blocked from running reviews.
- When `tool-lean` is absent on a host, the Lean formalization and finding-verification jobs catch
  `ImageUnavailableError` inside `LeanContainerRunner` and degrade cleanly to
  `COMPLETED_WITH_GAPS` with structured gap telemetry rather than failing the pipeline.

To provision and pin `tool-lean` on a review host:

```bash
python3 containers/build.py --validate-only
python3 containers/build.py fetch tool-lean
# Optional: stage full APT closure, native lean4checker, and Mathlib4 v4.37.1 .olean cache
containers/tools/lean/acquire_assets.sh --with-lean4checker --with-mathlib4
python3 containers/build.py build tool-lean
appsec-review update-image-pins --include-manual --write
```

Once `appsec-review/tool-lean:4.37.1` is recorded in host-local `deploy/dagster/host-pins.toml`,
`LeanContainerRunner` binds its immutable `sha256:...` image ID automatically on every invocation.

## Smoke and security checks

Run startup and security boundary checks on a provisioned host:

```bash
python3 containers/build.py smoke tool-lean
python3 containers/build.py security tool-lean
```

`python3 "$APPSEC_REVIEW_LEAN_FLEET/fleet.py" run -- /opt/lean/bin/lake --version` checks that the image starts
on the fleet.

The deterministic functional smoke helper ([`smoke.py`](../../fixtures/lean/smoke.py)) validates:

1. A kernel-checked safety theorem (`clampIndex_lt_bound`) discharging with exit `0` and `0`
   `sorryAx` / `Lean.ofReduceBool` / `Lean.trustCompiler` axioms.
2. Rejection of a `sorry`-tainted theorem (`unsound_claim`) via `-DwarningAsError=true` or
   `#print axioms` `sorryAx` detection.
3. A concrete `decide`-checked counterexample witness (`buggyCheck_exists_counterexample`) with
   `0` forbidden axioms, plus kernel rejection of a false counterexample claim.

## Licensing and provenance

Lean 4 (`v4.37.1`) is licensed under `Apache-2.0`; its exact upstream license text (`LICENSE-LEAN4`
in [`assets.lock.json`](assets.lock.json)) is retained at `/usr/share/doc/lean4/LICENSE`. Supporting
Ubuntu 24.04 packages (`zstd`, `git`, `ca-certificates`, and base shared libraries including
`libgmp10`) are pinned by exact snapshot URL, byte size, and SHA-256 in `assets.lock.json`.
