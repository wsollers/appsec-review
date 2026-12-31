# Dagster deployment

This deployment turns the application runtime's typed execution plan into a real Dagster DAG. The
code location discovers semantic jobs from `JobRegistry`, reads schedules and executor/concurrency
settings from `appsec-review.toml`, and maps each application unit to a Dagster node. Dagster owns
dependencies, multiprocess scheduling, node selection, and visibility. Application lifecycle
methods still allocate application attempts, validate unit receipts and artifacts, and publish
accepted handoffs and manifests.

The Compose project contains PostgreSQL, the optional `result-cache` (Garnet), a gRPC code location,
the webserver, and the daemon. Only
the web console is published, on `127.0.0.1:3000` by default (see `APPSEC_DAGSTER_WEB_PORT` below).
The repository's `runs/` and `data/` directories
are mounted into the Dagster containers, and `targets/` and `rules/` (the checked-in rule packs) are
mounted read-only; PostgreSQL and Dagster compute logs use named volumes.
The code location alone receives the host Docker socket. Every containerized step uses it: scanner
and tool images, project-image probes and builds, language builds, CodeQL, and the network-disabled
cve-bin-tool database builder. Socket access is equivalent to host root, so do not expose the code
location to untrusted code.

The current review-host configuration declares preinstalled CodeQL inventory and C/C++ runtimes
with `runner_source = "application"` and effective user `1000:1000`. The code location mounts
this checkout's exact `containers/tools/codeql/codeql_runner.py` read-only at its application
asset path. This lets the executor translate the file to a host-backed read-only tool mount;
an image-only application asset is insufficient. Keep the checkout and declared runner release
fixed during a review. These declarations do not rebuild or relabel the old image wrapper, and
an unmapped accepted dependency environment remains an explicit gap.
Use the integrated `main` checkout for both deployment and review launches, not another
worktree's configuration or virtual environment. Reload the stack with `lifecycle.py reload` after
integrating application code, then verify the loaded code location before launching.

For the [known smoke benchmark](../../docs/operations/smoke-scorecard.md#end-of-run-benchmark-plates),
start/reload passes a public repository/revision/digest catalog to the code location, not the guide.
The terminal completion op starts a non-root, offline Python scorer only for a matching completed
review. The guide is a read-only mount in that transient container only; the established report
renderer receives the generated plates, not the guide. The Linux Docker engine must resolve the
guide relative to the checkout's source bind, and the application dependency image must include
the pinned Pillow release. This adds no stack service or monitoring responsibility.

## Result cache

`result-cache` runs Microsoft Garnet 2.2.5, a Redis-compatible server, from the upstream Linux image
pinned by digest. The inference security review stores TTL-bounded pointers to completed blue-role
cell results there (endpoint `redis://result-cache:6379/0`). The service publishes no host port,
holds at most 128 MiB of entries in memory (`--memory`; the oldest are evicted first; no volume),
and runs within 0.5 CPU, 512 MiB and 256 PIDs. Garnet requires `AUTH` with
`APPSEC_RESULT_CACHE_PASSWORD`. Compose passes that password to Garnet as a generated config file
(`configs:`, mounted at `/run/appsec-result-cache/garnet.conf`), not as a command-line argument, so
`docker inspect` does not show it (inline `configs` content needs Docker Compose 2.23.1 or later).
Only the code location receives the variable.
The cache is fail-open. The code location depends on it only for start ordering
(`condition: service_started`, `required: false`), and reviews run uncached if it is down.
`ops.py` reports the cache as optional and does not count it toward stack health. However,
`lifecycle.py start` uses `up --wait`, so it still reports a failure if the cache never becomes
healthy, even though the other services are running. The healthcheck sends an unauthenticated `PING`
through bash's `/dev/tcp`, because the image has no Redis client. A `-NOAUTH` reply shows that the
server is up and enforcing auth. For a Windows-containers host, build the Nano Server image in
[`containers/services/garnet/`](../../containers/services/garnet/README.md).

## Native WSL review-host limits

The instrumented Freeciv deployment uses Docker Engine inside Ubuntu-22.04, not the Docker
Desktop daemon. Its checkout, Docker image store and restored PostgreSQL/Dagster volumes remain
on the Linux filesystem. Keep Docker Desktop stopped; its original data is retained for recovery,
not a second authoritative scheduler. WSL currently reports approximately 32 GiB of RAM.
This is observed host capacity, not permission to change the global WSL configuration.

The Compose services require the operator-provisioned systemd cgroup-v2 hierarchy below.
Do not use these deployment settings with an unconfigured daemon or a cgroupfs-based Desktop
daemon. The repository does not provision the host units automatically.

| Slice | CPU ceiling | RAM ceiling | PID ceiling |
| --- | --- | --- | --- |
| `appsecreview.slice` | 24 | 28 GiB | 12288 |
| `appsecreview-actions.slice` | 8 | 10 GiB | 2048 |
| `appsecreview-services.slice` | 16 | 20 GiB | 6400 |
| `appsecreview-engine.slice` | 2 | 2 GiB | 2048 |

Every slice has `MemorySwapMax=0` (`scripts/configure-wsl-slices.sh` provisions and verifies the four
units). The native daemon's `cgroup-parent` defaults to the actions
slice; Docker and containerd service drop-ins place their processes in the engine slice.
Compose places all five services in the services slice (`MemoryMax=20G`). Their individual CPU/RAM/PID
limits are code location 12/14 GiB/3072, PostgreSQL 1/1 GiB/1024, result cache 0.5/512 MiB/256, webserver
0.5/1 GiB/512 and daemon 0.5/1 GiB/512. Each container's memory-plus-swap limit equals its memory limit.
`APPSEC_REVIEW_MAX_COPILOT_DAEMONS` (per step process) and `APPSEC_REVIEW_GLOBAL_MAX_COPILOT_DAEMONS`
(whole container) default to `auto`: the number of Copilot worker processes follows free memory and the
provider, see `[capacity]` in [job tuning](../../docs/operations/job-tuning.md#how-many-calls-and-workers-run-at-once).
A number there sets a fixed upper limit.
Verify kernel limits and actual process membership, not merely the configuration files.

These RAM ceilings are defaults. A host with more memory, or one reviewing a large native target, sets
`APPSEC_REVIEW_SLICE_MEMORY`, `APPSEC_REVIEW_SERVICES_SLICE_MEMORY` and `APPSEC_REVIEW_ACTIONS_SLICE_MEMORY`
in `deploy/dagster/.env` and runs `scripts/configure-wsl-slices.sh`, which writes them to the systemd units so
they survive a WSL restart. `APPSEC_REVIEW_CODE_LOCATION_MEMORY` in the same file sets the code-location
container limit at every `lifecycle.py start` or `reload`. Keep the container below the services slice, and
the services slice within the root slice; do not change limits with `docker update` or
`systemctl set-property`, because the next reload or WSL restart discards them.

### WSL disk cache limit

On a host that also runs Windows containers, the WSL disk cache can take most of the memory. Set
`APPSEC_REVIEW_WSL_CACHE_LIMIT` (whole gibibytes, for example `12G`) in `deploy/dagster/.env` and run
`scripts/configure-wsl-cache-limit.sh`. It installs a service that trims the cache to the limit, also after a WSL
restart. Remove the value and run the script again to remove the service. `--check` reports whether the service
matches the setting. Run the script again after an update that changes it.

The service trims only while Windows needs the memory: less than an eighth of the Windows memory is free, or less
than a quarter while a process-isolated Windows container runs. It asks Windows through `powershell.exe`, and only when the cache is over the
limit. Without an answer it keeps the cache below the limit. It asks the kernel to reclaim only the excess, through
`/sys/fs/cgroup/memory.reclaim`; where that is missing or fails, it drops the whole cache.

### Host capacity files

A lost `.env` value falls back to its default, and a long run is then killed when memory runs out. A host
capacity file prevents this. `deploy/dagster/capacity/<name>.toml` lists the least memory a host must have
for the code location and the three slices. The overlay `<name>-capacity-overlay.toml` requires the file with
the same `<name>`. An overlay without such a file requires nothing of the host.

- `review-start` checks the capacity of the selected overlay, also for `--dry-run` and restarts.
- `run-readiness --capacity <name>` checks it in the `host` step.
- `APPSEC_REVIEW_CAPACITY=<name>` in `deploy/dagster/.env` makes it apply to every `lifecycle.py start`,
  `reload` and `status`, to `run-readiness` and to `review-start`, whatever the overlay. The key is read only
  from that file, not from the shell. A name without a file is refused.

The check compares the `.env` values and the live slice limits with the file. It also refuses when the actions
slice is smaller than the overlay's `review_policy.resources.memory_mb`. When a slice is idle and does not exist
yet, the check reads its unit in `/etc/systemd/system`. `review-start` also checks the memory limit of the running
code-location container. To fix a refusal, edit `deploy/dagster/.env`, run `scripts/configure-wsl-slices.sh`,
then run `lifecycle.py reload` while no review is running. A native Windows stack has no slices, so only the
code-location limit is checked there.

Without a required capacity, `review-start` only warns when the actions slice is smaller than the budget. In WSL,
`review-start` and `run-readiness` also warn when the Windows system drive has less than 10 GiB free.

### Review budget and capacity overlays

The checked-in review-action budget allows 12 CPUs, 16384 MiB, six I/O slots and 512 MiB staging
per reservation. The largest configured CodeQL compile reserves 8 CPUs and 9728 MiB
(8192 MiB tool RAM, 1024 MiB container overhead and 512 MiB staging), within that budget.
Application/model workers are charged to the separate services slice. SDK peak memory is
unmeasured; these ceilings enforce a stop on exhaustion, not a performance guarantee.
The capacity-only Freeciv overlay reduces concurrent review teams to one while retaining all
packages, viewpoints, languages, models, assurance and token/tool budgets.

After preservation, resource, authentication and runtime-integrity approval:

```bash
scripts/stack-start.sh --profile copilot-prod --target freeciv \
  --overlay freeciv-instrumented/capacity-overlay.toml --no-probe
scripts/review-start.sh --profile copilot-prod --target freeciv \
  --overlay freeciv-instrumented/capacity-overlay.toml --stop-on-first-error
```

For full production concurrency on `WSOLLERS1` paired with the Gemini 4 Carbon (`high` reasoning)
runtime profile (`profiles/copilot-carbon-prod.toml`), select
[`test/acceptance/WSOLLERS1-capacity-overlay.toml`](../../test/acceptance/WSOLLERS1-capacity-overlay.toml),
which sets `review_teams = 6`, `io_slots = 4` (retaining `cpu = 8` and `memory_mb = 10240` for
CodeQL reservations) and cgroup-matched Dagster step pools (`scanner = 4`, `cpp_build = 2`,
`cpp_analysis = 4`, `inference_teams = 2`, which the adapter raises to 3; see
[Executor and pools](#executor-and-pools)):

```bash
scripts/stack-restart.sh --profile copilot-carbon-prod --target appsec-review-smoke-cpp \
  --overlay WSOLLERS1-capacity-overlay.toml --no-probe
scripts/review-start.sh --profile copilot-carbon-prod --target appsec-review-smoke-cpp \
  --overlay WSOLLERS1-capacity-overlay.toml
```

For a large native target on a host with 16 CPUs and at least 47 GiB, select
[`test/acceptance/large-native-capacity-overlay.toml`](../../test/acceptance/large-native-capacity-overlay.toml).
It sets `cpu = 16` and `memory_mb = 19456`, so two CodeQL containers can run at once. It requires the limits in
[`capacity/large-native.toml`](capacity/large-native.toml): code location 26 GiB, root slice 42 GiB, services slice
32 GiB and actions slice 21 GiB. The services and actions limits add up to more than the root limit, so they cannot
both be full at once. The actions slice also keeps its limit of 8 CPUs, which the two containers share.

```bash
scripts/run-readiness.sh --only host --capacity large-native
scripts/stack-restart.sh --target <name> --overlay large-native-capacity-overlay.toml
scripts/review-start.sh --target <name> --overlay large-native-capacity-overlay.toml
```

A same-run restart must keep the overlay its parent run recorded, so this overlay applies to new reviews only.
`scripts/review-restart.sh` reads the recorded overlay, reloads the stack with it and refuses a different one. CodeQL in
Windows containers does not need this overlay, because those containers do not use this budget for their memory.

The start command alone does not establish authentication or launch safety. Complete the separate
non-inference authentication checks before submission. The overlay is mounted read-only under
`/opt/app/test/acceptance` and inherited by the application workers. It needs no image rebuild.
A deployment-only commit must record its own source SHA separately from the retained image's
immutable image ID, with measured source-identity evidence for mounted
application/configuration/guidance assets. Changes to mounted application code require
`lifecycle.py reload`; only dependency, tool or signing-verifier changes require a rebuild. No resource configuration commissions a derived-image builder or authorizes a retry.

## Build, start, verify, and stop

For the opt-in `copilot-dev`, `copilot-dev-astra-6.2`, `copilot-dev-gemini`, `copilot-dev-opus-5.5`, `copilot-prod`,
`copilot-carbon-prod`, `copilot-prod-astra-6.2`, `copilot-prod-opus-5.5`, `copilot-prod-opus-5.6`, `copilot-prod-hybrid`, `copilot-prod-neon`, `copilot-prod-neon-hydrogen` and `copilot-prod-neon-no-build` profiles, follow
[the separate Copilot account setup](../../docs/operations/model-profiles.md#copilot-with-a-separate-github-identity).
Bootstrap records `APPSEC_COPILOT_CONFIG_DIR`, and lifecycle/smoke commands select
`compose.copilot.yaml` instead of the Claude overlays. Its `runtime-copilot` image includes the
pinned SDK runtime and the native Copilot CLI 1.0.102 on `PATH`. The build retrieves the official
Linux x64 or ARM64 CLI archive, checks its pinned SHA-256 and byte size, and verifies the installed
version; credentials are never part of the image. Only the code location mounts the dedicated
worker login. Set
`APPSEC_REVIEW_PROFILE=copilot-dev-astra-6.2`, `copilot-dev-gemini` or `copilot-dev-opus-5.5` for development comparisons,
or explicitly select `copilot-prod`, `copilot-carbon-prod`, `copilot-prod-astra-6.2` or
`copilot-prod-opus-5.5`, `copilot-prod-opus-5.6`, `copilot-prod-hybrid`, `copilot-prod-neon`, `copilot-prod-neon-hydrogen` or `copilot-prod-neon-no-build` for production (or pass `--no-build` on `review-start` for a one-off source-only run; CBMC bounded model checking is disabled by default; set `APPSEC_REVIEW_CBMC=true` or pass `--cbmc` on `stack-start`/`stack-restart` and `review-start` to include `job_cbmc_analysis`, or `--no-cbmc` on `review-start` to skip it per run); the operator scripts accept the same names with `--profile`.
For a bounded first look, select `fast-triage` (Claude CLI) or `copilot-fast-triage`.
`copilot-prod` uses Sonnet 5.5 with an Opus 5.5 `strong` verifier/judge. Both `copilot-prod` and
`copilot-dev` inherit the `planner` and `verifier` models of the base file, which use the Claude CLI.
The all-Copilot catalog guard refuses these mixed-provider configurations. The three `copilot-dev-*` comparison
profiles bind all slots to `gpt-6.2-astra`, `gemini-4-carbon` or `claude-opus-5.5`, respectively, at `high`.
The full-scale Copilot profiles have much larger token budgets than `dev`. The total review time has no limit in
any of them, nor in `dev` and `prod`.
The Carbon profile explicitly selects Gemini 4 Carbon/high for every model profile and does
not establish distinct-model verification, as is also true of the uniform development comparisons.
See the profile guide for exact inherited limits and
provider-readiness gaps. Rebuild an older image only when its dependencies, SDK/runtime or verifier
need changing; changing profile TOML alone requires source reload, not an image build.
Active-run guards still apply. Git/GitHub CLI credentials remain independent.
The Claude-specific requirements below apply to `dev` and `prod`, not the Copilot profiles.

The operator scripts in `scripts/` wrap the commands below (stack start, stop, restart, rebuild,
status and logs; review start, watch, status and stop) with an active-run guard; see
[`docs/operations/operator-scripts.md`](../../docs/operations/operator-scripts.md).

Run these commands from a native checkout on each host: `~/projects/appsec-review` in WSL or a
Windows drive checkout in PowerShell. Do not run the WSL deployment from `/mnt/c` or `/mnt/f`.
Each checkout has its own ignored `.env`, `runs/`, `data/`, target files, Claude login, Compose
project, image, PostgreSQL volume, and Dagster storage volume. Stacks using one daemon share that
engine, so stop one before starting the other. The lifecycle and live smoke commands enforce this
within that daemon; they cannot discover a second scheduler on a different daemon.
Bootstrap preserves the existing database and result-cache secrets (`DAGSTER_POSTGRES_PASSWORD`,
`APPSEC_RESULT_CACHE_PASSWORD`), generating either only when it is absent, while refreshing host-specific paths and removing
Linux-only settings from the Windows environment. On Linux and WSL it records the operator uid/gid so the
code location does not leave root-owned files in the bind-mounted `runs/` and `data/` trees. It
records the Docker socket group id and adds that supplemental group to the code location so tool
containers remain usable.
Bootstrap also refreshes the resolved local Claude CLI binary, `~/.claude` directory, and
`~/.claude.json` state file whenever all three exist, regardless of the configured provider.
On Linux and WSL, `compose.claude.yaml` requires `APPSEC_CLAUDE_BINARY`,
`APPSEC_CLAUDE_CONFIG_DIR`, and `APPSEC_CLAUDE_STATE_FILE`; install and sign in to `claude` before
bootstrap or set them by hand. It mounts those paths read-only into the code location. On native
Windows, `compose.windows.yaml` installs the pinned Linux Claude CLI in the code-location image
and persists its login in the `claude-home` Docker volume. After starting, sign in with:

```powershell
docker compose --env-file deploy/dagster/.env -f deploy/dagster/compose.yaml -f deploy/dagster/compose.windows.yaml exec code-location claude auth login
```

Choose the Claude subscription login. The Windows host's Claude login is separate from this
container login; neither is copied into the image or repository.
`targets/` is mounted writable at `/opt/app/targets`: acquisition creates checkouts there and
builds write their outputs (binaries, libraries, generated assets) into the checkout. For a target
already beneath it, set `APPSEC_REVIEW_TARGET` to its container path for the lifecycle and launch
commands; otherwise the deployment defaults to `/opt/app/targets/appsec-multi-vuln`. To have
`target_acquisition` acquire a configured multi-component system into `targets/<id>/` before intake,
set both `APPSEC_REVIEW_SYSTEM=<id>` and `APPSEC_REVIEW_TARGET=/opt/app/targets/<id>` in
`deploy/dagster/.env`; the code location refuses to start a review when the two disagree. See
[`../../docs/operations/target-acquisition.md`](../../docs/operations/target-acquisition.md).

The runtime profile is `APPSEC_REVIEW_PROFILE` (`dev` by default; `prod` opts into the more capable
models and larger token limits from `profiles/prod.toml`, mounted read-only alongside
`appsec-review.toml` at `/opt/app`). It is the containers' default, set when they are created
(`scripts/stack-restart --profile prod`); `scripts/review-start --profile` selects another profile of
the same provider family for one run. See [model profiles](../../docs/operations/model-profiles.md).

```bash
python deploy/dagster/bin/bootstrap.py
python deploy/dagster/bin/lifecycle.py build
python deploy/dagster/bin/lifecycle.py start
python deploy/dagster/bin/lifecycle.py status
python deploy/dagster/bin/verify.py
```

The console is then available at <http://localhost:3000>. The verification command checks the live
HTTP endpoint and GraphQL workspace, then compares the connected jobs and schedules with
`appsec-review.toml`, including cron, time zone, and enabled state.

The published host port is `APPSEC_DAGSTER_WEB_PORT` (default `3000`; an integer from 1 to 65535),
read like Compose does: the process environment, then `deploy/dagster/.env`. `ops.py` and the
`scripts/` wrappers, `smoke.py`, `verify.py`, `run_report.py`, `recover_runs.py`, `review_run.py`, and
`stepwise.py` derive their default URL from it unless `--url` (or, for `ops.py`, `APPSEC_DAGSTER_URL`)
is given, and refuse an invalid value. On Windows, WSL forwards a WSL stack's `localhost:3000` to the
Windows host, so to run a Windows stack alongside a WSL stack set `APPSEC_DAGSTER_WEB_PORT=3001` (for
example) in the Windows checkout's `deploy/dagster/.env` and open <http://localhost:3001>.

### Signed image

The stack runs only a signed **tooling** image, and the Python package it serves is signed
separately at every launch. The image contains the interpreter, pinned dependencies, the Docker
client, provider CLIs and the signing verifier; it contains no application sources (the build fails
if `appsec_review` is importable inside it). Compose mounts the checkout's release closure read-only
at `/opt/app` (`src`, configuration, `profiles`, `docs/schemas`, `containers`, `pipeline`, `rules`,
`scripts`, `tools/cve-bin-tool`, the declared requirement files) and the envelope directory
`deploy/dagster/signing/` at `/opt/appsec-review/signing`. See
[Deployment image and source mount](../../docs/architecture/deployment-image-and-source-mount.md).

`lifecycle.py build` runs, in order and on the host:

1. `docker build --target <stage>` of the profile's final stage (`runtime`, `runtime-copilot`, or
   `runtime-windows`) with the local tag `appsec-review-dagster:<platform>[-copilot]`;
2. `sign-image` of the resulting image ID with the operator key, then `verify-image` of that ID;
3. atomically record the verified ID in `.env` as the selected image for the next launch. A failed
   build or signature verification leaves the previous selection untouched.

It is needed only when a dependency, a tool or the signing verifier changes; editing application
code never requires it.

`lifecycle.py start` and `reload` select `APPSEC_REVIEW_DAGSTER_IMAGE` from the process environment,
then `.env`. Either must be an exact `sha256:<id>`; an empty or malformed selection refuses the
launch. Only a first launch with neither selection resolves the host/profile's build tag. A missing
or unverifiable pinned image never falls back to that tag. They verify the selected image against
the host trust anchors before any Compose command; a failure exits 3 without starting anything,
and the operator scripts report `refused`. They then run `appsec-review signing sign-modules`
over the checkout's `src/appsec_review` into the
ignored `deploy/dagster/signing/python-modules.json` and `verify-modules` against the trust anchors
(a failure also exits 3), and Compose launches exactly that ID (`pull_policy: never`, no `build:`
section) with the checkout and the fresh envelope mounted. Only a successful Compose launch
records its verified ID in `.env`; signing or Compose failures preserve the previous selection
(a failed Compose operation can still have partially recreated services). `stack-rebuild` and
`stack-start --build` select the newly built ID even if the caller exported an older pin.
`stack-start` only auto-builds a missing first image when no image is pinned; recovering a missing
pinned image requires an explicit build or restoration of that exact image. A development host may set
`APPSEC_UNSIGNED_MODULES=1` in `.env` to skip module signing and launch with
`APPSEC_REVIEW_REQUIRE_SIGNED_MODULES=0`; `lifecycle.py` prints a warning, the image is still
verified, and the mounted sources run unverified until the next launch without the flag. `reload`
recreates every service that runs the image (`code-location`, `webserver`, `daemon`;
`host.IMAGE_SERVICES`) and leaves PostgreSQL and the result cache running, so no service keeps an
older image or an older envelope; it is the whole deployment step after a code edit. Plain
`docker compose ... exec` commands reuse the recorded ID. Read-only Compose actions (`config`, `status`,
`logs`, `stop`) substitute an unlaunchable placeholder when no ID is recorded. The image variable has no
default, so `docker compose up` without a recorded or exported ID fails. Do not run
`docker compose up` directly or set `APPSEC_REVIEW_DAGSTER_IMAGE` by hand: Compose itself does not
re-verify the ID it is given.

The code location re-checks inside the container before it serves. Its Compose command is
`python -m appsec_review.signing.container_self_check -- python -m appsec_review.runtime.release
--root /opt/app --verify-assets --exec dagster code-server start ...` (`host.SELF_CHECK_COMMAND`
followed by `host.LAUNCH_COMMAND`), and it receives `APPSEC_REVIEW_DAGSTER_IMAGE`. After the gate,
the launch step verifies the mounted runtime assets and catalogs, measures
`implementation-release.json` from the mounted checkout onto `/var/dagster/release/`
(`APPSEC_REVIEW_RELEASE_MANIFEST`, read by every service and by `docker compose exec` CLI commands),
and execs the code server. The gate finds its own
full container ID from the Docker bind mounts of `/etc/hostname`, `/etc/hosts` and
`/etc/resolv.conf` in `/proc/self/mountinfo`, and runs `docker container inspect` by that ID through
the mounted socket. It requires the reported `.Id` to be that ID, `.Config.Hostname` to be the
container's host name, and `.Image` to equal `APPSEC_REVIEW_DAGSTER_IMAGE` exactly. It then verifies
the image ID against the mounted trust anchors and envelopes with the configured `[signing]` policy.
On success it prints a `container-image-self-check` JSON line with status `verified` and execs the
code server. On any failure it prints status `refused` and exits 3, so the code location never
becomes healthy and the webserver and daemon, which wait for it, are not started. With
`image_enforcement = "disabled"` (the default; enforcement is opt-in with `"required"`) it prints
status `disabled` and starts the server unchecked. `appsec-review.toml` is mounted read-only at
`/opt/app/appsec-review.toml`, so a change to `[signing]` takes effect after `lifecycle.py reload`. The
gate itself runs from verified modules, because the image's `sitecustomize.py` verifies the package
first. `lifecycle.py reload` recreates the code location, so the gate runs again with the newly
verified ID. The gate does not replace host verification: access to the Docker socket is
root-equivalent, and a malicious image can simply omit its own check, so the host-side verification
in `lifecycle.py` remains the authority. A webserver or daemon started with `--no-deps` may not wait
for a healthy code location and then skips the gate.

Inside the final stages every Python process runs the image's `sitecustomize.py` (a copy of
`signing/sitecustomize_shim.py` in the interpreter's standard library directory). It loads the
root-owned verifier from `/opt/appsec-review/signing-bootstrap/` and verifies
`/opt/app/src/appsec_review` (`APPSEC_REVIEW_MODULE_ROOT`) against
`/opt/appsec-review/signing/python-modules.json` with `/usr/bin/openssl` and the mounted trust anchors.
If verification fails, the process exits with code 78. The image contains no keys. Compose mounts
`APPSEC_SIGNING_TRUSTED_KEYS_DIR` (default `/etc/appsec-review/signing/trusted-keys`) and
`APPSEC_SIGNING_IMAGE_SIGNATURES_DIR` (default `/var/lib/appsec-review/signing/images`) read-only at the
same container paths as `[signing]` in `appsec-review.toml`. Both host directories must exist before
start. The signatures directory must be writable by the operator who runs the build.

The host-side steps use `APPSEC_SIGNING_PRIVATE_KEY` (default
`~/.config/appsec-review/signing/private/operator.pem`, created with `appsec-review signing keygen`),
`APPSEC_SIGNING_OPENSSL` (default `/usr/bin/openssl`), and `APPSEC_SIGNING_PYTHON` (default: the Python
that runs the lifecycle, which needs this checkout's dependencies). Set them in the environment or in
`.env`.

The operators' public anchors are committed under [`trusted-keys/`](trusted-keys/README.md)
(`appsec-review signing export-trust-anchor --into deploy/dagster/trusted-keys` after `keygen`);
`sudo appsec-review signing install-trust-anchors` installs them into the host trust directory. The
checkout is a distribution point for anchors, never the trust directory itself.

The signing design, key custody, operator runbook and named gaps are in
[`docs/operations/signing.md`](../../docs/operations/signing.md).

The shared runtime image also loads the container runtime catalog during its build, before any
profile-specific stages. Every enabled tool manifest must survive `.dockerignore`, including
manual tools such as `containers/report/latex/tool.toml`; manual selection does not make a
manifest optional. The report renderer's downloads and build assets remain excluded. This check
applies to every runtime profile without changing image-pin requirements.
Run the offline packaging regression tests with
`python -m pytest tests/test_runtime_catalog_packaging.py --basetemp=test/tmp/catalog-packaging`.
These tests stage catalog assets through the build-context exclusion rules and exercise the same
catalog-loading command used by the image build; they do not build or restart the deployment.

Reload the image services (code location, webserver and daemon) after an application code
change (run `lifecycle.py build` first only when dependencies, tools or the signing verifier
changed), then prove that the workspace reconnected:

```bash
python deploy/dagster/bin/lifecycle.py reload
python deploy/dagster/bin/verify.py
```

Use the code-location CLI as a non-executing manual smoke check. It imports the same definitions
served to the webserver and prints the discovered semantic jobs:

```bash
docker compose --env-file deploy/dagster/.env -f deploy/dagster/compose.yaml exec code-location dagster job list --module-name appsec_review.orchestration.dagster.definitions
```

Launch `third_party_data_sync` manually from the console only when a real external-data refresh is
intended; it performs network, filesystem, and isolated Docker work. The following command launches
through the live Dagster instance and retains the Dagster id for terminal verification:

```bash
dagsterRunId=$(python3 -c 'import uuid; print(uuid.uuid4())')
docker compose --env-file deploy/dagster/.env -f deploy/dagster/compose.yaml exec -T webserver dagster job launch -w /opt/dagster/home/workspace.yaml -l appsec_review -j third_party_data_sync --run-id $dagsterRunId
# Wait for this run to finish in the Dagster console before verifying it.
python deploy/dagster/bin/verify.py --run-id $dagsterRunId --evidence "runs/metadata/dagster-verification/$dagsterRunId.json"
```

Launch the deterministic review graph through the same live instance. After target planning, static
evidence collection runs independently from project-image resolution, buildability probes, generic
language-build execution (including its WebAssembly output-family lane), C++ compiled analysis, and post-build security assessment. The branches join before OWASP assessment, so a
slow or failed compiled tool cannot erase completed static evidence. Build-command provenance,
binary inspection, deterministic checks, and immutable `build_security` shards remain covered by
the retained `wave1_review` job. Its target mount is read-only, while application receipts and
handoffs remain in the ignored `runs/` mount:

```bash
dagsterRunId=$(python3 -c 'import uuid; print(uuid.uuid4())')
docker compose --env-file deploy/dagster/.env -f deploy/dagster/compose.yaml exec -T webserver dagster job launch -w /opt/dagster/home/workspace.yaml -l appsec_review -j wave1_review --run-id $dagsterRunId
python deploy/dagster/bin/review_run.py watch --run-id $dagsterRunId
python deploy/dagster/bin/verify.py --run-id $dagsterRunId --evidence "runs/metadata/dagster-verification/$dagsterRunId.json"
```

For an operator launch from WSL, `review_run.py` generates and prints the Dagster UUID, launches
`wave1_review`, and queries its live status. Keep the UUID for `status` or `watch`:

```bash
python3 deploy/dagster/bin/review_run.py submit
python3 deploy/dagster/bin/review_run.py watch --run-id DAGSTER_UUID
```

Dagster's running failure and cancellation sensors launch `wave1_error_state` when the whole
`wave1_review` run reaches either terminal state. That job queries up to five recent failure events
through the Dagster instance API and writes
`runs/metadata/dagster-error-state/<dagster-uuid>.log`. Its first line gives the Dagster and
application run ids and terminal status; the following lines name the failed steps and messages.
Use `python3 deploy/dagster/bin/review_run.py status --run-id DAGSTER_UUID` to query the live
Dagster status and show the last lines of that file. The file can appear shortly after Dagster
marks the source run terminal because the daemon launches the error-state job asynchronously.

The running `wave1_step_failure_state` sensor reports each failed step while the `wave1_review` run
continues, so a watcher can start an investigation without waiting for the run to end. Every 15
seconds it reads `STEP_FAILURE` events of `STARTING`, `STARTED` and `CANCELING` `wave1_review` runs
from the Dagster event log, and drains a tracked run once more after it leaves those statuses. The
sensor evaluates in the code location, which mounts `runs/`, and writes directly without launching
a Dagster run. Its contract for watchers:

- **Path:** `runs/metadata/dagster-error-state/<dagster-uuid>/steps/<step-key>.attempt-<n>.log`.
  `<step-key>` is the Dagster step key with every character outside `[A-Za-z0-9_.-]` replaced by
  `_` and truncated to 150 characters. `<n>` is the failed attempt, one more than the step's earlier
  `STEP_UP_FOR_RETRY` events. A re-execution has a new Dagster UUID and so a new directory.
- **Content:** seven `key=value` lines, in this order: `dagster_run_id`, `application_run_id`
  (the `appsec/application_run_id` tag, or `unallocated`), `step_key` (unsanitized), `attempt`,
  `event_storage_id`, `timestamp` (UTC ISO 8601 of the Dagster event), and `message` (the root-cause
  error collapsed to one line of at most 700 characters).
- **Idempotency:** each file is written once, atomically, and never rewritten. The sensor cursor
  maps tracked Dagster run ids to event-log cursors and advances only after the files are written,
  so a daemon restart or lost cursor rewrites nothing and misses nothing for a tracked run. A
  watcher may treat each new file as one new failure. Steps skipped because of an upstream failure
  have no file. A run that starts and ends between two sensor ticks is reported only by the
  run-level file below.

The run-level `<dagster-uuid>.log` file is unchanged and still appears when the run ends.

For a `wave1_review` run, repeat `--required-family <family>` (for example `native` or `dotnet`)
to require zero-gap `SUCCEEDED` language-build receipts for that family and resolve their
retained capture artifacts; the verifier fails if any such receipt is missing, failed, or gapped.

With the current registry and shipped configuration, the cross-job dependencies are (from
`wave1_dependencies` in `src/appsec_review/orchestration/topology.py`):

```text
model_connectivity -> image_pin_verification -> target_acquisition -> review_intake -> target_catalog
target_catalog -> source_history_analysis, build_environment_analysis, ci_configuration_analysis,
                  lean_formalization, binary_evidence_indexing
source_history_analysis + build_environment_analysis -> target_analysis_plan
target_analysis_plan -> project_build -> language_build
target_analysis_plan -> evidence_collection
language_build -> tree_sitter_ast -> change_context_analysis
language_build -> artifact_indexing, sanitizer_build
artifact_indexing -> debug_symbol_indexing, test_coverage, profile_data, artifact_security_analysis
language_build + evidence_collection -> cpp_compiled_analysis
cpp_compiled_analysis -> clang_static_analysis, cpp_symbol_index, post_build_security_assessment
artifact_indexing + cpp_compiled_analysis -> dependency_intelligence
artifact_indexing + cpp_symbol_index + tree_sitter_ast -> codeql_analysis
codeql_analysis + artifact_security_analysis + change_context_analysis + ci_configuration_analysis
  + dependency_intelligence + profile_data + test_coverage -> review_prioritization
clang_static_analysis + review_prioritization -> code_graph_index
code_graph_index + binary_evidence_indexing + debug_symbol_indexing
  + post_build_security_assessment -> security_tagging
security_tagging -> owasp_control_assessment -> threat_model_generation -> threat_model_report
sanitizer_build + threat_model_generation -> review_data_indexing -> review_package_assembly
  -> document_issue_analysis -> independent_review_club -> inference_security_review
inference_security_review -> source_only_judgment
inference_security_review -> remediation_planning
lean_formalization + inference_security_review -> lean_finding_verification -> poc_generation
remediation_planning + poc_generation -> remediation_validation -> dossier_publication
dossier_publication + source_only_judgment -> final_publication_gate
final_publication_gate -> openvex_export, final_report_publication, detailed_finding_report
```

The list leaves out an edge when a longer path already implies it: `codeql_analysis`, for example, also reads
`language_build`. The edges come from the `Artifact` objects that each job consumes and from
`schedule_after`, not from a list kept by hand. These jobs are off as shipped and are not shown:
`cbmc_analysis`, `esbmc_analysis`, `cpg_analysis`, `svf_alias_analysis`, `results_repository_push`,
`memory_introspection`, the ten jobs that decide findings with Lean models, and `library_reachability`, which runs between
`threat_model_generation` and `review_data_indexing` when it is on.

Disabled jobs are transparent: their edges disappear and dependents keep their remaining inputs.
`wave1_review` contains every registered, enabled job except the standalone
`third_party_data_sync` and the internal `build_iteration`. Its last jobs are `threat_model_report`,
`openvex_export`, `final_report_publication` and `detailed_finding_report`.

The direct CLI runs the same graph; see
[`docs/operations/wave1-review.md`](../../docs/operations/wave1-review.md).

The code location also defines:

- one Dagster job per registered semantic job, named from that job's `name` in
  `appsec-review.toml` (for example `target_catalog` or `codeql_analysis`), with its nodes
  namespaced `standalone__`; a standalone launch joins the application run named by its
  `appsec/application_run_id` tag, and reads that run's published upstream outputs
  (`jobs/<job_id>/<instance>/current/`);
- `ci_configuration_review`: `model_connectivity -> image_pin_verification -> target_acquisition -> review_intake ->
  target_catalog ->
  ci_configuration_analysis`;
- `project_build_review`: `model_connectivity -> image_pin_verification -> target_acquisition -> review_intake ->
  target_catalog -> build_environment_analysis ->
  target_analysis_plan -> project_build -> language_build -> artifact_indexing -> debug_symbol_indexing ->
  artifact_security_analysis`.

The configured schedule and a manual launch enter the same generated semantic DAG. Schedule cron,
time zone, and enabled state come only from
`jobs.job_third_party_data_sync.schedule` in `appsec-review.toml`; the current declaration is
`0 0 * * *` in `UTC`, enabled.

Dagster and the application intentionally allocate different run ids. Dagster uses its UUID for
control-plane history. `JobRunner` allocates the date/serial application id used by immutable
receipts. When each job attempt is claimed, the Dagster run receives `appsec/application_run_id`
and `appsec/trigger` tags; when each job finalizes, it receives `appsec/<job_id>/attempt` and
`appsec/<job_id>/status` tags. The application attempt id also appears in node output metadata
(`application_attempt_id`), alongside structured metadata for unit statuses, snapshots, counts,
gaps, and receipt paths. The application `status.json` contains the reverse
`orchestration.system=dagster` and `orchestration.run_id=<Dagster UUID>` link. The verification
command validates both directions rather than inferring success from one system alone.

`wave1_review` shows intake and catalog units followed by the configured analysis jobs. Static evidence
collection and project-build processing both start from the target-analysis plan. Generic
language-build execution waits for accepted project-build probes while its source and WebAssembly
lanes remain independent. Coverage and profile ingestion branch from accepted artifact indexing;
C++ analysis waits for native receipts, Clang static analysis waits for the compiled scopes,
and dependency intelligence joins catalog, build, artifact, and evidence outputs while
also waiting for the compiled C/C++ branch when present. The code-graph job
normalizes the CodeQL exports and cross-check inputs. Review prioritization and code-graph
indexing precede security tagging; the default-enabled OWASP assessment consumes their bounded
classification/tag-cloud context, never treating it as control proof. `review_data_indexing` waits for the
jobs that produce its evidence and audits the composed view. Each evidence
branch has scan, normalize, and producer-owned index nodes. Its cheap manifest barrier waits for a
truthful terminal disposition from every static branch and verifies every immutable shard; then
publication moves the `current` link. OWASP assessment waits for the static-evidence,
post-build, prioritization, graph and tagging branches, then precedes package assembly, hunting and
red/blue/independent verification. It is enabled by default in assessment mode across shipped profiles; worker
and fresh blinded reviewer inference are implemented, but live-model efficacy is not established.
Only four narrow Python static procedures are supported despite complete pinned catalogs.
See [OWASP operations](../../docs/operations/owasp-control-assessment.md). The direct CLI's
`start`, `resume`, `plan-resume` and `--restart-from-job` also leave out disabled jobs; OWASP
can be explicitly disabled with `jobs.job_owasp_control_assessment.settings.enabled = false`
before freezing a run.
The configured multiprocess executor allows unrelated branches to overlap;
Grype alone waits for Syft.

A producer failure is not a clean scan and not a framework failure. It becomes a durable `FAILED`,
`BLOCKED`, `PARTIAL`, or `NOT_APPLICABLE` disposition, with bounded receipts and gaps, and can yield
`COMPLETED_WITH_GAPS`. Hash, path, configuration, receipt, manifest, and index-integrity
failures still fail the Dagster run.

### Inspect published review packages

After `wave1_review` succeeds, use the **application run id** in its Dagster tags (or the
verification receipt). The package node `review_package_assembly__publication__publish_packages`
records `package_directory`, `accepted_manifest_sha256`, counts, and `coverage_gap_count` in its
application result. The directory is `out/review_packages/<content-sha256>/` below
`runs/<application-run-id>/jobs/job_review_package_assembly/default/current/`. Open its
`manifest.json` for package IDs, hashes, counts, and run-wide gaps; open a listed package JSON for
safe build command facts, function and build-action binding, source-local tags, Clang references,
evidence provenance, and lead-specific gaps. These are review leads, not adjudicated findings.
The `document_issue_analysis__analysis__map_and_adjudicate` node records a private
candidate ledger, `out/document_issue_ledger/ledger.json` of `job_document_issue_analysis`. A source mapping is
a navigation result; its empty finding and scoring lists do not mean the target is clean.

To validate a package directory against the current accepted manifest before use, run from the
repository root in the same environment as the run:

```bash
python -c "from pathlib import Path; from appsec_review.retrieval import RetrievalCore; from appsec_review.review_packages import verify_review_packages; run='APPLICATION_RUN_ID'; core=RetrievalCore(Path('runs'),run); print(verify_review_packages(core,(Path('runs')/run/'jobs/job_review_package_assembly/default/current/out/review_packages/CONTENT_SHA256').resolve())['counts'])"
```

Use `appsec-review plan-resume --run-id <application-run-id> --target targets/appsec-multi-vuln`
before a direct resume. For Dagster, launch `wave1_review` with
`--tags '{"appsec/application_run_id":"<application-run-id>"}'` as described above. The package
job reruns when its configuration, implementation, indexing input, or source snapshot
changes. Old attempt directories stay unchanged. A new index manifest invalidates
their current-use validation; inspect the attempt that `current` names. An absent package
directory or a failed package node is incomplete coverage, while the manifest's `coverage_gaps`
enumerate producer and lead-context limits in an accepted package set.

Stop containers without deleting persistent state:

```bash
python deploy/dagster/bin/lifecycle.py stop
```

For diagnostics:

```bash
python deploy/dagster/bin/lifecycle.py logs
python deploy/dagster/bin/run_report.py --stale-seconds 3600
python deploy/dagster/bin/lifecycle.py config
```

## Stepwise acceptance of wave1_review

**`stepwise.py` does not start at present.** It imports `tagged_upstream_handoffs`, which the code no longer
has, and every command, even `--help`, ends with an `ImportError`. Its commands also look for each job's
output through `data/jobs/<job>/latest.json` and `handoff.json`, as does `verify.py --run-id`; jobs no
longer write those files ([T-5305](../../docs/TODO.md)). The section describes the tool as it worked for the
older run layout. To check one job of a current run, read
`runs/<run-id>/jobs/<job>/<instance>/current/status.json` and `gaps.jsonl`.

`stepwise.py` runs every `wave1_review` job as its own single-job Dagster job, one at a time,
against one application run. Each launch goes through the webserver into the mounted code location,
so a job runs with the same uid/gid, mounts and Docker socket as in `wave1_review`. The job order
and each job's upstream handoffs come from the mounted code location
(`python -m appsec_review.orchestration.topology`). The launcher names the accepted upstream handoffs in the `appsec/upstream_handoffs` run tag.
The job's begin op checks each one against the run's `latest.json` pointer, so a standalone job binds
the same handoffs it would receive inside the graph.

```bash
python3 deploy/dagster/bin/stepwise.py init --target /opt/app/targets/appsec-multi-vuln
python3 deploy/dagster/bin/stepwise.py accept --job model_connectivity --tag TAG
python3 deploy/dagster/bin/stepwise.py next           # launch, wait, check the next job
python3 deploy/dagster/bin/stepwise.py check --job JOB  # re-check without relaunching
python3 deploy/dagster/bin/stepwise.py accept --job JOB --tag TAG
# ...repeat next/accept for every job, then run a full wave1_review (review_run.py submit)...
python3 deploy/dagster/bin/stepwise.py compare --app-run FULL_RUN_ID --tag TAG
```

- `init` launches the first job without a run id, so the job allocates the application run the
  same way Dagster does. `--target` must equal the code location's `APPSEC_REVIEW_TARGET`. The walk
  state is stored at `runs/metadata/stepwise/<app-run>/state.json`.
- `check` prints the Dagster status with each failed step's root cause, the job's terminal status,
  its deduplicated gaps with counts, and any PARTIAL or FAILED units. It then audits everything the
  job wrote under `runs/<app-run>/`, `runs/metadata/` and `data/`. The audit flags owners that differ
  from `APPSEC_UID:APPSEC_GID`, root-owned entries, entries the operator cannot read, world-writable
  entries, dangling or escaping symlinks, scratch or temporary leftovers, an attempt still marked
  RUNNING after Dagster finished, and missing or mismatched receipts, handoffs and artifacts. The
  check fails on a Dagster failure or on any audit finding. Gaps are reported but never fail it. The
  full report is written under `runs/metadata/stepwise/<app-run>/checks/`.
- `accept` re-runs the check and refuses if it fails. It also refuses unless the target checkout's
  `HEAD` is the commit `TAG` names. It writes the normalized output to
  `test/acceptance/<TAG>/<job>.json`, with a `<job>.provenance.json` sidecar that records the corpus
  tag, target commit, repository commit, application run and Dagster run. It then records a seed of
  the run (below). Jobs are accepted strictly in graph order.
- `compare` normalizes each job of a full run and diffs it against the accepted files. Each
  difference is classed as `job-status`, `gap-added`, `gap-removed`, `finding-added`,
  `finding-removed`, `coverage` or `volatile`. The command exits non-zero on anything other than
  `volatile`.

**Seeds.** Each `accept` freezes the run as it stands after that job: the whole of `runs/<app-run>/`,
plus the shared inputs a job can read, which are `runs/metadata/` (without the stepwise, error-state
and recovery records) and `data/`. The per-entry manifest is committed as
`test/acceptance/<TAG>/seeds/after-<job>.manifest.json`. It lists each entry's path, type, sha256,
size, mode, and owner role (`deployment` means `APPSEC_UID:APPSEC_GID`). Each manifest is a delta
against the previous seed and is pinned to that seed's full digest. The bytes are kept out of git in
a content-addressed store, `data/acceptance-seeds/blobs/` (ignored). Successive seeds share every
unchanged file. Shared files over 1 MiB are recorded by digest only.

```bash
python3 deploy/dagster/bin/stepwise.py seed --tag TAG --after JOB [--replace]
python3 deploy/dagster/bin/stepwise.py next           # runs the job after JOB on the seeded run
python3 deploy/dagster/bin/stepwise.py verify-job --tag TAG --job JOB [--replace]
```

`seed` restores the run under its original run id, byte for byte, then checks every hash, mode
and owner. The id cannot be rewritten: the retrieval manifests that handoffs hash carry `run_id`, so
a new id would change every downstream handoff identity. A different `runtime.runs_dir` also changes
the resolved configuration the run is bound to. As a result, only one copy of a given seed run can be
live at a time. `--replace` moves the existing tree and walk state to
`runs/metadata/stepwise/displaced/`. If shared inputs have drifted from the seed, the restore fails
unless you pass `--restore-shared` (write the stored bytes back) or `--allow-shared-drift`.
`verify-job` seeds the job's graph-order predecessor, which contains every upstream the job reads.
It then runs the job, checks it, and diffs its normalized output against the accepted file. This is
the known-good regression check for a single job.

**Parity.** `parity` proves that the local launcher (`appsec-review run`) and Dagster produce the
same output for one job from the same starting state
([`docs/processes/local-dagster-parity.md`](../../docs/processes/local-dagster-parity.md)).

```bash
# deploy/dagster/.env: APPSEC_REVIEW_TARGET=/opt/app/targets/cpp-multivuln and
# APPSEC_REVIEW_MODEL_RECORDING=record, then recreate the stack.
python3 deploy/dagster/bin/stepwise.py parity --tag cpp-multivuln-v1 --job model_connectivity \
  --target /opt/app/targets/cpp-multivuln
python3 deploy/dagster/bin/stepwise.py accept --job model_connectivity --tag cpp-multivuln-v1
python3 deploy/dagster/bin/stepwise.py parity --tag cpp-multivuln-v1 --job JOB [--replace]
```

For each job, `parity` does the following, one step at a time:

1. Restores the seed of the job's predecessor. The first job instead starts a new run, and its
   local side gets an empty run bound to the same configuration.
2. Runs the job through Dagster, which records every model response.
3. Moves the Dagster run tree, its walk state and every shared path it added aside. Shared files
   it changed are restored from the seed store.
4. Restores the same seed again and runs `appsec-review run JOB --upstream-from-run` with model
   replay.
5. Audits and normalizes the local output, then puts the Dagster side back for `accept`.

The verdict is one of these:

- `PARITY OK` (exit 0): both sides succeeded and no difference is outside the masked volatile
  fields.
- `DIFFERENT` (exit 3): the outputs differ.
- `INVALID COMPARISON` (exit 3): the two handoffs disagree on implementation, configuration,
  validation, source fingerprint, input or upstream identity, such as when the mounted
  code location was reloaded from another commit.
- `RUN FAILED` (exit 1): either side failed, or the local write audit found something.

The report, both normalized outputs, the local log and the recordings are kept under
`runs/metadata/stepwise/parity/<app-run>/<job>/<time>/`, beside both parked trees.

## Serial smoke tests

Run each platform on that actual host: `windows` from native PowerShell, `wsl` from a WSL shell,
and `linux` from a native Linux shell. A Windows machine running WSL can exercise two cases; it
cannot claim native Linux coverage. Run one case at a time against the shared Compose project.

```text
python deploy/dagster/bin/smoke.py --platform windows --mode config
python deploy/dagster/bin/smoke.py --platform windows --mode live
python deploy/dagster/bin/smoke.py --platform windows --mode feeds
```

Replace `windows` with `wsl` or `linux` on the corresponding host. `config` validates resolved
Compose services, mounts, and Claude CLI placement without changing the deployment. `live` builds
and starts the stack, checks CLI version and subscription authentication, and verifies the connected
Dagster workspace. `feeds` does the same, then launches **one** `third_party_data_sync` Dagster run,
waits for it to finish, and verifies all six published branches (NVD, OSV, MITRE, KEV, EPSS, and
cve-bin-tool) against the run receipts and current pointers. It writes a verifier report under
`runs/metadata/dagster-smoke/<platform>/<Dagster UUID>.json`.

Live modes hold a shared lock under `runs/metadata/` and refuse to start while Dagster has any
non-terminal run. Do not schedule the three platform cases or feed cases concurrently. If a smoke
process dies, inspect its Dagster run and the lock owner before removing the stale lock. Live feed
mode makes real network requests and may take hours on a first NVD bootstrap.

To close specifically enumerated non-terminal records during an authorized recovery, use the
supported Dagster GraphQL termination API and retain the default host-level recovery receipt under
`runs/metadata/dagster-recovery/`:

```bash
python deploy/dagster/bin/recover_runs.py --reason "authorized deployment recovery" --run-id <enumerated-id>
```

Repeat `--run-id` for each exact ID from the immediately preceding report. The command refuses
missing or already-terminal targets so it cannot catch a run launched after enumeration.
Use `--policy MARK_AS_CANCELED_IMMEDIATELY` only for a stale/orphaned record whose original worker
can no longer acknowledge safe termination; the receipt records that policy.

Do not use `down --volumes` during normal operation; that deletes the Dagster and PostgreSQL state.

## Executor and pools

`[orchestration.dagster]` in `appsec-review.toml` sets `executor` (only `multiprocess` is
accepted) and `max_concurrent` (1 to 64, default 8) for every generated job.
`[orchestration.dagster.pools]` sets a per-pool limit (1 to 64), applied as a tag concurrency
limit on `appsec/pool`. The adapter assigns each node a pool from its unit id:

| Pool | Nodes |
| --- | --- |
| `lifecycle` | Per-job begin and finalize nodes, and `__`-prefixed units. |
| `owasp_validator` | `validation.*` units. |
| `owasp_verification` | `verification.*` and `join.*` units. |
| `cpp_build` | `prepare`, `configure`, `compile`, `catalog`, `image`, `probe`, and `execute` steps. |
| `cpp_analysis` | `compiled`, `ast`, `ir`, `codeql`, `joern`, `binary`, `provenance`, `inspection`, `deterministic`, and `inference` steps. |
| `ci_linter` | `*_scan` tasks under `ci_analysis`. |
| `scanner` | Other `*_scan` tasks. |
| `index` | `*_index` tasks. |
| `application` | Everything else. |

Nine jobs route by job before these step-name heuristics (`_JOB_STEP_POOLS` and
`_JOB_DEFAULT_POOLS` in `orchestration/dagster/adapter.py`):

| Job | Steps with their own pool | Other steps |
| --- | --- | --- |
| `job_inference_security_review` | `lead_review`, `hunt_review`, `club_verification`, `attack_chains`: `inference_teams`; `scoring`: `inference_score`; `publication`: `lifecycle`, but its task `compare_approved_questions`: `inference_teams` | `application` |
| `job_independent_review_club` | `club`: `inference_teams`; `publication`: `lifecycle` | `application` |
| `job_remediation_planning`, `job_remediation_validation` | `assess`: `inference_teams`; `acceptance`: `lifecycle` | `application` |
| `job_dossier_publication`, `job_threat_model_report` | `acceptance`: `lifecycle` | `application` |
| `job_threat_model_generation` | `publication`: `lifecycle` | `application` |
| `job_review_data_indexing` | `publish`: `lifecycle` | `index` |
| `job_code_graph_index` | none | `index` |

All other jobs follow the step names. For `job_poc_generation` that puts `compile` in `cpp_build` and
every other step in `application`.

Shipped limits: `lifecycle` 1, `scanner` 6, `ci_linter` 8, `index` 4, `cpp_build` 4, `cpp_analysis` 6,
`owasp_validator` 4, `owasp_verification` 4, `inference_teams` 2 and `inference_score` 4. The adapter raises
`inference_teams` to 3 so that `club_verification.verify_propositions` never starves `lead_review.teams`;
`CrossLaneTeamSemaphore` bounds the actual model calls. `application` has no configured
limit and is bounded only by `max_concurrent`.

## Environment variables

`deploy/dagster/.env` (from bootstrap; see `.env.example`) supplies Compose interpolation:
`DAGSTER_POSTGRES_PASSWORD`, `APPSEC_RESULT_CACHE_PASSWORD`, `APPSEC_UID`/`APPSEC_GID`, `APPSEC_REVIEW_TARGET`, optionally `APPSEC_REVIEW_PROFILE` (any [profile name](../../docs/operations/model-profiles.md#what-the-profiles-are), default `dev`), the three
`APPSEC_CLAUDE_*` bind paths for Linux/WSL, and optionally `ANTHROPIC_API_KEY`. More optional keys:

| Key | Effect |
| --- | --- |
| `APPSEC_REVIEW_SYSTEM`, `APPSEC_REVIEW_PRODUCT` | The declared system to review and the product name of its runs. |
| `APPSEC_REVIEW_EXCLUSIONS_FILE` | Host limits and exclusions, a file under `data/`; see [job tuning](../../docs/operations/job-tuning.md#shared-timeouts). `start` and `reload` stop with exit code 3 when it is missing or lies elsewhere. |
| `APPSEC_REVIEW_CBMC` | `true` adds `job_cbmc_analysis`. |
| `APPSEC_REVIEW_ESBMC` | `true` adds `job_esbmc_analysis`. |
| `APPSEC_REVIEW_*MEMORY`, `APPSEC_REVIEW_WSL_CACHE_LIMIT`, `APPSEC_REVIEW_CAPACITY` | Host limits; see [Native WSL review-host limits](#native-wsl-review-host-limits). |
| `APPSEC_DAGSTER_WEB_PORT` | Port of the web page on this host (default 3000). |
| `APPSEC_COPILOT_CONFIG_DIR` | Copilot sign-in directory of the code location. |
| `APPSEC_MSVC_CONTEXTS_DIR` | Adds `compose.msvc.yaml`, which mounts the Docker context of the Windows engine; see [Windows scripts](../../scripts/README.md#preparing-a-windows-host). |
| `APPSEC_REVIEW_LEAN_FLEET` | Folder with the Lean fleet client (`fleet.py` and `spool/`). Adds `compose.lean-fleet.yaml`, and all Lean checks then run on the fleet. Needed only for the opt-in jobs that model the target's code; see [Where Lean runs](../../containers/tools/lean/README.md#where-lean-runs). |
| `APPSEC_REVIEW_LEAN_CONTAINERS` | How many Lean containers this stack may have on the fleet at once (default 8). |
| `APPSEC_XBOX_PUSH_TOKEN` | Token for the results push. Only the code location gets it. |

`lifecycle.py start` records
`APPSEC_REVIEW_DAGSTER_IMAGE`, the verified image ID, there; the optional `APPSEC_SIGNING_*` settings
are described under [Signed image](#signed-image). The optional `APPSEC_REVIEW_HOST_DISK` adds
`compose.host-disk.yaml`; see
[the drive below a WSL disk](../../docs/operations/poc-generation.md#the-drive-below-a-wsl-disk). Compose passes
`ANTHROPIC_API_KEY` (empty by default) only to the code location; it is used only by models
configured with `provider = "anthropic-api"`, and the `claude-cli` transport removes it from the
CLI's environment. `APPSEC_REVIEW_CONFIG` is fixed to `/opt/app/appsec-review.toml` by
`compose.yaml` and the image; the adapter loads that file to build the definitions. On Windows,
the subscription CLI login persists in a named Docker volume and must be completed once after the
first start.

## Tests

Run the full repository suite on the host. It skips only the optional Dagster tests when that
dependency is absent. Then run the deployment-specific suite in the pinned image:

```bash
python -m pytest -q
docker build --file deploy/dagster/Dockerfile --target test --tag appsec-review-dagster-test .
docker run --rm appsec-review-dagster-test
```

The `test` stage is built from `runtime-base`, before the module envelope is copied and enforcement
is enabled. It does not enforce signed modules and needs neither the envelope nor trust anchors. The
inherited `APPSEC_REVIEW_*` signing paths have no effect unless
`APPSEC_REVIEW_REQUIRE_SIGNED_MODULES=1` or `APPSEC_REVIEW_MODULE_SIGNATURE` is set. The
`runtime-base` build checks that `site` imports the signing `sitecustomize.py`, that
`APPSEC_REVIEW_MODULE_ROOT` is the installed package, and that enforcement without an envelope exits
78.

The deployment tests cover TOML schedule generation, registry discovery, repository-wide node-name
uniqueness, manual/scheduled graph convergence, structured metadata mapping, multiprocess branch
overlap and barrier ordering, and application-failure propagation. Live acceptance
evidence and its scope are described in `deploy/dagster/verification/README.md`.
