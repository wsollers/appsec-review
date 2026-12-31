---
title: "Container packaging"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_image_pin_verification"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Container packaging

`catalog.toml` is the inventory for every image built by `build.py`. For the legacy audit it
accounts for all 42 audited legacy image variants. The current enabled inventory contains 52
images: 37 tool images, four shared runtime bases, and eleven build environments including the
[manual Windows MSVC build environment](buildenv/msvc/README.md). An
entry is always `enabled`, `deferred`, `replaced`, or `retired`; absence is not a decision.

## Moving forward, not reproducing

Images are built to work on the host that runs reviews, then recorded. Byte-identical rebuilds and
cross-host comparison are not goals. Upstream archives move, so an acquisition or rebuild may
produce new bytes; that is expected. When an image breaks or an asset no longer matches, re-acquire
from the current upstream, rebuild, smoke it, and record the result: the new asset size and SHA-256
in its `assets.lock.json` and the new image ID in its pins. A lock or pin records what a working
build used. It is not a target to recreate. Do not chase an old hash or compare image IDs between
machines.

The [generated tool matrix](../docs/generated/matrix-tool-bucket.md) lists the catalog tools and
their consumers. Catalog enablement means the image is available for provisioning, not that every
consumer is enabled or provides complete coverage. For example, `tool-report-latex` replaces
`audit-report` for [PDF rendering](report/latex/README.md), while Joern's consumer remains disabled.

[`tool-cbmc`](tools/cbmc/README.md) is a reusable C/C++ bounded model-checking image.
[`job_cbmc_analysis`](../docs/operations/job_cbmc_analysis.md) consumes it for automatic,
bounded analysis of eligible accepted scanner seeds; this does not change the Lean proof lane.

[`tool-esbmc`](tools/esbmc/README.md) is a second bounded model checker with a Clang front end, for
the C++11 to C++20 sources CBMC rejects. [`job_esbmc_analysis`](../docs/operations/job_esbmc_analysis.md)
uses it if a run switches that job on. The image is marked `manual = true`, so `job_image_pin_verification`
does not block a host that has not built it; the job records a gap there instead.

[`tool-lean`](tools/lean/README.md) packages Lean 4 (`v4.37.1`, `lake`, `lean`, `leanchecker`,
and the read-only `/opt/lean-cache/mathlib4` `.olean` cache) for offline formalization build
replay, axiom auditing, and bounded finding-obligation verification. It is marked `manual = true`
so unprovisioned hosts are not blocked by `job_image_pin_verification` (`containers/build.py build tool-lean`
and `appsec-review update-image-pins --include-manual --write` provision and pin it on a host),
and `LeanContainerRunner` overrides per-invocation memory to `4g` (`--memory-swap 4g`) alongside
`--cpus 2`, `LEAN_NUM_THREADS=2`, `-M 3072`, and `-T 200000`. The jobs that model the target's code and
decide findings run Lean only on a fleet of servers; see [Where Lean runs](tools/lean/README.md#where-lean-runs).

[`tool-exe-viewer`](tools/exe-viewer/README.md) packages `peelf_viewer` v1.1.0 from
`https://github.com/wsollers/exe_viewer` (release archive pinned in
[`tools/exe-viewer/assets.lock.json`](tools/exe-viewer/assets.lock.json)) for offline binary
dissection and call-fanout/CFG graph extraction.

CodeQL is the exception: its licensed source image is operator-provided and its derived
`appsec-review-codeql:*` analysis images are built by the CodeQL job
(`src/appsec_review/codeql/runtime.py`), so they are packaged outside the catalog as described in
[`tools/codeql/README.md`](tools/codeql/README.md). The catalog keeps the legacy `audit-codeql`
entry `deferred`.

[`services/garnet/`](services/garnet/README.md) is also outside the catalog. It holds the Windows Nano
Server build of the Garnet result-cache service, which an operator builds on a Windows-containers
Docker host. This cache service is not a review build environment. On Linux, Compose uses the
upstream Garnet image pinned by digest. The separately cataloged Windows MSVC image, unlike
Garnet, is a review executor, but the Linux `build.py` never provisions it (even with
`--include-manual`).

## Build and validation

The Bash and PowerShell launchers call the same engine and therefore have identical selection and
failure behavior:

```text
containers/build-all.sh --list
containers/build-all.sh --validate-only
containers/build-all.sh build tool-gitleaks tool-semgrep tool-infer
containers/build-all.sh build --all --jobs 4 --continue-on-error
containers/build-all.sh smoke --all
containers/build-all.sh security --all

containers/build-all.ps1 --list
containers/build-all.ps1 --validate-only
containers/build-all.ps1 build tool-gitleaks tool-semgrep tool-infer
containers/build-all.ps1 build --all --jobs 4 --continue-on-error
containers/build-all.ps1 smoke --all
containers/build-all.ps1 security --all
```

Running either launcher with no arguments means `build --all` (`--all` skips images marked `manual = true` unless `--include-manual` is passed; explicit `<id>` arguments still target manual images directly). `list <ids>` restricts the listing
and `list --json` prints machine-readable id, state, tag, and dependencies. `smoke` runs the startup
version check; `smoke --functional` adds the fixture-based functional checks. Set
`APPSEC_DOCKER_BIN` to use a Docker-compatible client other than `docker` for the engine's build,
smoke, and security commands. Acquisition helpers may still call `docker` directly; the
application runtime also invokes `docker`.

`build <ids>` builds only the named images. A dependency that already exists on this host is used as
it is, and the command prints its image ID; a missing one is built first. `--rebuild-dependencies`
builds the existing ones too.

All checkouts on a host share its Docker tags, so a build in one checkout can change the image that
another one runs with. Therefore every image that has a tag already is built as `<tag>-candidate`:

- If it is the same image as before, nothing changes.
- If it is another image, the tag moves only if the [host pins](../docs/operations/image-pin-verification.md)
  exist and don't pin that tag, or if `--replace-pinned <id>` names the image. The old image first gets
  the tag `<tag>-replaced-<12 digits of its ID>`, because Docker drops an image that loses its last tag.
  The [upkeep pass](../docs/operations/run-archive-and-disk-upkeep.md#which-images-are-removed) removes older
  replaced copies, but never the newest one of an image.
- Otherwise the build of this image counts as failed. The tag stays where it was, and the new image
  stays available as `<tag>-candidate`.

A second worktree has no `deploy/dagster/host-pins.toml`, so no existing tag moves from there.
`APPSEC_REVIEW_HOST_PINS` can point to the host's file instead.

Before each build, external artifacts are downloaded over HTTPS into an ignored `downloads/`
directory and verified against the declared byte size and SHA-256 in `assets.lock.json`. Tool and
base image build steps run with networking disabled. Build environments use their catalog
`build_network`: most permit networked APT installation; the Node/TypeScript layer uses `none`.
Base-image resolution and host-side acquisition can also reach the network. Every catalog build
passes `--provenance=false --sbom=false`: under
Docker 29's containerd image store BuildKit otherwise wraps each export in a timestamped attestation,
so an image whose layers were all cache hits still gets a new ID, everything `FROM` it rebuilds, and
its pin moves on every run (seen on HAL5000, 2026-11-09: four full 25-minute builds of unchanged recipes). Logs and the machine-readable summary
(`appsec-review/container-build-summary/2`) are written under `runs/container-builds/<run-id>/`.
Each result records status, image ID in `digest`, tag, log paths and the build's telemetry: `duration_seconds`
split into `fetch_seconds` and `build_seconds`, `assets` (`current`/`fetched`/`acquired` counts and bytes),
`size_bytes`, and `steps` parsed from the `--progress=plain` BuildKit log (`steps`, `cached_steps`,
`executed_steps`, `errored_steps`, `unfinished_steps`, `executed_seconds`, `slowest_step`). The summary's
`metrics` object totals these and names the `slowest` images and the dependency **critical path** — the
chain of images whose durations add up to the most, which is the lower bound on wall time at any
`--jobs` and therefore what to shorten first. The same report is printed at the end of every build
and by `containers/build.py report [summary.json] [--json]` (default: the latest summary). Any failed,
blocked, or skipped image makes the command fail, including with `--continue-on-error`. Images that install Python wheels offline with `--require-hashes` take them
from their asset lock, so a requirements bump must update the lock too;
`tests/test_container_requirements_lock.py` checks that every `requirements.txt` pin with a locked
wheel names that wheel's version and SHA-256.
`--timeout-seconds` bounds each `docker build` (default 1800, 60..14400). The review pipeline never
runs this builder: the operator rebuilds and re-pins images on the host, and every review verifies in
`job_image_pin_verification`, before intake, that each enabled image and pin resolves locally to
exactly its pinned image; see
[`../docs/operations/image-pin-verification.md`](../docs/operations/image-pin-verification.md).

Some locked assets are **host-local**: the launcher cannot download them, a helper produces them, and
the lock pins the result. The catalog names the helper as `acquire = "<script>"` and `build.py` runs it
when any locked local file under the image's `downloads/` is missing or does not match the lock —
once per host, the first time the image is built there, and again after a re-lock — removing the
files that no longer match first (the helpers produce what is missing and keep what exists), then
verifies the result; bytes that no
longer match mean the upstream moved, and re-locking is a reviewed edit, not something the launcher
does. Seven images have one: `tool-native-cpp`, `tool-report-latex`, `tool-cbmc`, `tool-esbmc`, `tool-lean` and `tool-svf` (`.deb` closures
resolved against the Ubuntu **snapshot** service inside a pinned image by their `acquire_assets.sh`,
with the host's CA bundle lent read-only; the lock URL is the archive root, which marks the artifact
as not fetchable) and `tool-tree-sitter` (`acquire_assets.sh` downloads the two
hash-locked wheels and runs `acquire_assets.py` in the pinned base for the grammar libraries; its lock
has no `artifacts` list, the wheels and grammars themselves are the local files). The helpers may use
the network; these seven tool-image build steps do not. `tool-sqlite-fts` has no asset lock.

## Rule and query packs

Every analysis rule and query pack is registered in [`../rules/registry.toml`](../rules/registry.toml)
and verified by the builder:

```text
containers/build.py query-packs            # every enabled pack
containers/build.py query-packs <pack-id>
```

CodeQL packs are type-checked with `codeql query compile --check-only` inside their pinned image
with networking disabled; Semgrep and PMD packs are validated the way the review invokes them. Any
pack that does not verify fails the command, and the failure names the pack, the error count and
the first error with its file and line. Logs are written under
`runs/container-builds/<run-id>/logs/<pack-id>.verify.log`.

The registry pins the analysis library each pack is written against (`library`), and verification
asserts that version is installed before compiling. Image smoke tests prove a tool starts; they do
not prove our queries still compile against the library the image ships. See
[`../rules/README.md`](../rules/README.md) for the field reference.

## Runtime boundary

`runtime-policy.toml` is the packaging acceptance boundary: no network, non-root UID/GID 10001,
read-only root, all capabilities dropped, `no-new-privileges`, bounded CPU/memory/PIDs/time/output,
a read-only target mount, and one writable scratch mount. The policy's values apply to
every image, with one exception: an `[execution]` table in a `tool.toml` names other limits that a job may
apply when it starts the tool. The jobs that share `jobs/cpp_index_scopes.py` apply the whole table (`tool-clangd-indexer`
and `tool-clang-static-analysis`: 4 CPUs, 4 GiB, 512 PIDs, 900 seconds). `job_artifact_security_analysis`
reads only its `timeout_seconds` (`tool-cve-bin-tool`: 1800) and uses the smaller of that value and its own
`settings.timeout_seconds` (600 by default). Image definitions package tools only.
Application jobs own arguments and translate tool output into findings.

At application execution, `ContainerExecutor` uses the application's non-root numeric UID/GID
when available, falling back to the manifest's `10001:10001`, and grants owner-only scratch access.
Its admission queue timeout is separate from the tool's execution timeout. This scanner boundary
does not describe network-enabled image provisioning or every build/provider executor.
Production Dagster images also contain tooling rather than the application checkout; Compose mounts
the source read-only. The deployment Dockerfile's `test` stage does copy source. See
[deployment image and source mount](../docs/architecture/deployment-image-and-source-mount.md).

Host-local `deploy/dagster/host-pins.toml` bindings are frozen into resolved configuration and
applied when loading the runtime catalog with that configuration. The application executor refuses
a local image whose ID differs from its effective expected ID
(`src/appsec_review/container_runtime/executor.py`). With the opt-in
`[signing] image_enforcement = "required"`, pinned or not, it also refuses
an image whose id has no signature envelope from a trusted operator key. The default is
`"disabled"`; explicit signature verification, including the deployment lifecycle's image check,
still verifies signatures. See [`../docs/operations/signing.md`](../docs/operations/signing.md).
Image-ID pins are host-local:
a rebuilt image's id is not reproducible across hosts, results are never compared across hosts,
and a changed pin means rerunning, not a defect (asset locks stay exact). `job_image_pin_verification`
fails a review whose local images do not match their pins, and `appsec-review update-image-pins`
re-pins them on the host; see
[`buildenv/README.md`](buildenv/README.md) and T-051 in [`../docs/TODO.md`](../docs/TODO.md). Every enabled tool is
expected to have a static evidence-collection adapter unless its `tool.toml` sets
`static_adapter = false`; tools with that opt-out are run by their own jobs instead. `tool-ghidra`
is the one tool run by a pre-run command, `appsec-review binary-decompile`, which raises memory,
CPU, PID, and time limits from the typed `[binary_decompilation]` configuration and leaves every
isolation setting at this boundary (see
[`tools/ghidra/README.md`](tools/ghidra/README.md)).

## Updating a pin

1. Select a fixed upstream release and supported architecture; never infer another architecture
   from an amd64 artifact.
2. Review the authoritative project license and provenance.
3. Replace every artifact URL, exact byte size, and SHA-256 in `assets.lock.json`. Record signature
   verification when the upstream publishes a usable signature. A checksum over authenticated HTTPS
   is the minimum accepted verification mode.
4. Update `tool.toml`, the catalog version/tag/build argument, and any hash-pinned local rules.
5. Run validation, build the selected image, run startup and functional smoke tests, lint every
   Dockerfile, and record the result in the review artifact.

Do not pass secrets as build arguments. Acquisition verifies locked inputs before use; individual
recipes may execute their verified installers (for example Rust's component `install.sh`).
Cached downloads are disposable; the committed lock files are authoritative.
