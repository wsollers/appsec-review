---
title: "CodeQL images"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_codeql_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# CodeQL images

CodeQL has no enabled image in `containers/catalog.toml` and is not built by `containers/build-all.sh`
(the catalog retains deferred legacy entries). The
licensed CodeQL payload is downloaded from its pinned upstream release (see [`LICENSE.md`](LICENSE.md));
this directory holds the build script and the layers the repository adds on top of it. Run every command from the repository root.

## Licensed source image

Build both CodeQL images on any Linux Docker host (native Linux, or WSL 2 with Docker Engine or
Docker Desktop's WSL integration; never Windows PowerShell) with one command from the repository
root:

```bash
containers/tools/codeql/build-source-image.sh
```

The script downloads the official `github/codeql-action@codeql-bundle-v2.27.0` Linux x64 bundle and
the `github/codeql-coding-standards@v2.62.0` CERT C++ query packs into the ignored
`containers/tools/codeql/downloads/` directory, verifies both against pinned SHA-256 values,
builds the `buildenv-native-toolchain` base through `containers/build-all.sh` when it is missing,
then runs `docker build --network=none` for `Dockerfile.bundle` (`audit-codeql:local`) and
`Dockerfile.custom-source` (`audit-codeql:custom-2.27.0`) and prints the final image id. It needs
Bash, `docker`, `curl` and `sha256sum`; building a missing native-toolchain base also requires
Python 3.11+ for the catalog builder and permits its APT network access. Nothing is fetched from
a review host. Optional environment:
`APPSEC_DOCKER_BIN` (docker client), `CODEQL_LOCAL_TAG` / `CODEQL_CUSTOM_TAG` (alternative tags,
for example to rebuild without replacing pinned tags) and `CODEQL_KEEP_DOWNLOADS=1` (keep the
verified archives). CodeQL's license terms still apply (see [`LICENSE.md`](LICENSE.md)); never
commit the downloaded payloads.

Byte-identical rebuilds are not a goal: a fresh build has a new image id. The final image must pass
the runner's `inventory` action against `assets.lock.json` before updating its host source-image
binding. The lock and central configuration declare the source tag, not a host image ID.
`deploy/dagster/host-pins.toml` supplies the resolved
`jobs.job_codeql_analysis.settings.source_image_id`; the runtime refuses a source tag whose
identity changed. See [image pin verification](../../../docs/operations/image-pin-verification.md).
Customer review execution does not hash `assets.lock.json`,
the supplied runner or installed packs/extractors. Update the relevant
`review_policy.releases` declarations when platform material changes; missing declarations disable
reuse rather than restore payload fingerprinting.

## Windows source image (`windows/amd64`)

On a Windows Server container host (with `docker-windows` running in Windows containers mode),
build `audit-codeql-windows:custom-2.27.0` from the pinned upstream `codeql-bundle-win64.tar.gz`
and `coding-standards-codeql-packs.zip` archives:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File containers/tools/codeql/build-windows-source-image.ps1
```

`Dockerfile.windows-bundle` verifies the SHA-256 of `codeql-bundle-win64.tar.gz`, verifies and
installs the Microsoft Visual C++ Redistributable (`vc_redist.x64.exe`), and unpacks `C:\codeql`.
`Dockerfile.windows-custom-source` installs `cert-cpp-coding-standards` under
`C:\codeql\custom-queries\cert-cpp` and adds `C:\appsec\windows_codeql_runner.ps1`.
`Dockerfile.windows` layers `C:\codeql` and `C:\appsec` onto a Windows build environment image
such as `audit-buildenv-msvc:local`. The script does not build it. Only a build whose `docker_image`
names such an image needs it; the default `docker_image` is the source image above:

```powershell
docker -H npipe:////./pipe/docker_windows build --isolation=process `
  --network=appsec-build-offline --pull=false `
  --file containers\tools\codeql\Dockerfile.windows `
  --build-arg CODEQL_SOURCE_IMAGE=audit-codeql-windows:custom-2.27.0 `
  --build-arg BUILD_IMAGE=audit-buildenv-msvc:local `
  --tag <windows-codeql-build-image> containers\tools\codeql
```

### Analysis image

`Dockerfile.windows-analysis` adds a pinned Python and the same `codeql_runner.py` and export runner as
the Linux image to `audit-codeql-windows:custom-2.27.0`. It runs database creation, inventory, queries, query
compilation and graph export. It also has what C# extraction without a build needs offline:

- The pinned ASP.NET Core runtime 10.0.16 in `C:\dotnet`. Without a `dotnet` command the extractor fails.
- Library types in `C:\csharp-references` (.NET and ASP.NET Core) and from the .NET Framework 4.8 of the Windows base image.
  .NET's own `System.Data.dll` and `System.Data.Common.dll` are left out, because they replace the .NET Framework
  `System.Data.dll`, which alone has `System.Data.SqlClient`.

Build it on each Windows host:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File containers/tools/codeql/build-windows-analysis-image.ps1 -StageDirectory <folder>
```

Rebuild it after a change to `Dockerfile.windows-analysis`, `codeql_runner.py`, `batch_export.py` or the source image. The script prints the image
ID for the review settings; see [CodeQL operations](../../../docs/operations/codeql-analysis.md#windows-analysis-container).

### Header paths of 260 or more characters

The C++ extractor cannot open a header whose joined path, before `..` is resolved, has 260 or more
characters, although the compiler can. The rest of that source file is then missing from the database.
`Dockerfile.windows-custom-source` and `Dockerfile.windows` both add `extractor.exe.manifest` beside
`extractor.exe` and set `LongPathsEnabled` to 1, and the image build fails if either is absent
afterwards.

Both also give `extractor.exe` a new timestamp; its contents are unchanged. Once a container has run the
exe without a manifest, Windows ignores the manifest in every later container on that host whose exe has
the same path and timestamp. Without a new timestamp, a rebuilt image fails when it runs after an older
one.

An image built before this change does not have the fix. To get it:

1. Keep the old image under its own tag, because the rebuild moves the existing tag. Then rebuild the
   source image with the script above, and any `Dockerfile.windows` image.

   ```powershell
   docker -H npipe:////./pipe/docker_windows tag <image> audit-codeql-windows:before-long-path-fix
   ```

2. Prove it in the image that runs the builds. Run this command on the old image first, which should
   exit 3, and immediately afterwards on the new image, which must exit 0. Without the first run, the
   new image can pass by luck if no unfixed image ran just before it.

   ```powershell
   docker -H npipe:////./pipe/docker_windows run --rm --isolation=process `
     --network=appsec-build-offline `
     --mount "type=bind,source=$PWD\containers\tools\codeql,target=C:\proof,readonly" `
     --mount "type=bind,source=<compiler-folder>,target=<compiler-folder>,readonly" `
     <image> powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File C:\proof\extractor-long-path-proof.ps1 `
     -VcVars "<compiler-folder>\VC\Auxiliary\Build\vcvars64.bat" -Work C:\scratch\longpath
   $LASTEXITCODE
   ```

   `<compiler-folder>` is the Visual Studio or Build Tools folder on the host. For an image that
   contains the compiler, omit that mount and use the image's own folder, such as `C:\BuildTools`.
   Exit 0 means every length extracted. Exit 3 means the extractor still fails on long paths. Any
   other code means the test is not valid. To try the fix in an image built without it, add
   `-ApplyFix`; the change is lost with the container.
3. Replace `docker_image_id` in each `windows_build_script` or `windows_build_scripts` entry that sets
   it. Builds refuse an image with a different ID. Without `docker_image_id`, builds use whatever
   image the tag names.
4. If `[signing].image_enforcement` is `required`, [sign the new image](../../../docs/operations/signing.md).

A CodeQL CLI installed directly on a Windows host, such as the one `scripts/windows-codeql-capture.ps1`
runs, has the same limit and does not get this fix from the images.

## Derived analysis images

The CodeQL resolver (`src/appsec_review/codeql/runtime.py`) requests required layering through an
operator-commissioned bounded builder, using run/tenant-private tags and manifests under
`codeql-images/` metadata. Do not tag these by hand or bypass a missing backend with an
uncustomized image. See [builder requirements](../../../docs/operations/performance-assurance.md#scheduling-and-limits).
An operator-approved compatible runtime already installed by immutable image ID can instead use
[explicit preinstalled declarations](../../../docs/operations/codeql-analysis.md#explicit-preinstalled-runtimes).
That path performs no build and claims no cache reuse; it requires exact source/build/user/release
bindings and does not upgrade old manifests or runners. Once any declaration exists, an
environment that no declaration names is derived here only under
`jobs.job_codeql_analysis.settings.preinstalled_undeclared = "derive"` (the shipped value);
the default `"fail"` refuses it. A declared environment never falls back to derivation.
For an older image wrapper, explicit ordinary-only `runner_source = "application"` can supply the
current fixed application wrapper through a read-only bind, with distinct release/source
provenance and no image mutation. This does not supply missing CodeQL tools or target dependencies.
The manual commands below are separate platform-maintenance examples, not the customer-review
execution path or a substitute for backend commissioning; `<build-image>` is an accepted build
environment image and `<uid>:<gid>` its numeric non-root runtime user.

Both derived-image Dockerfiles make the bundled `/opt/codeql` tree readable and its directories
searchable with `chmod -R a+rX` before switching users. Upstream precompiled `.qlx` files can be
owner-only and owned by a different UID. Without this normalization, CodeQL rejects those plans
with `AccessDeniedException` and recompiles them, which can exhaust the query memory/time budget.
This does not grant write access or change query contents, the pinned source image, or asset hashes.
The operator's declared release participates in derived-image identity; update it when these
supplied instructions change. The customer-review path does not hash the Dockerfile.

The focused live regression test reads every bundled `.qlx` as non-root UIDs 1000 and 10001 across
the source-only and build-environment image paths, with a read-only filesystem and no network:

```text
.venv/bin/python -m pytest -q tests/test_live_codeql_toolchains.py -k precompiled_queries
```

`Dockerfile` copies `/opt/codeql` from the source image into an accepted build image:

```text
docker buildx build --load --pull=false --network none \
  --file containers/tools/codeql/Dockerfile \
  --build-arg CODEQL_SOURCE_IMAGE=audit-codeql:custom-2.27.0 \
  --build-arg BUILD_IMAGE=<build-image> \
  --build-arg RUNTIME_USER=<uid>:<gid> \
  --tag appsec-review-codeql:manual containers/tools/codeql
```

`Dockerfile.source` is used when the accepted build image is the source image itself:

```text
docker buildx build --load --pull=false --network none \
  --file containers/tools/codeql/Dockerfile.source \
  --build-arg CODEQL_SOURCE_IMAGE=audit-codeql:custom-2.27.0 \
  --build-arg RUNTIME_USER=<uid>:<gid> \
  --tag appsec-review-codeql:manual containers/tools/codeql
```

## Rebuild, re-pin and live verification

Every step runs on any Linux Docker host where Dagster and appsec-review run (native Linux or
WSL 2). Each one uses only the repository's Dockerfiles and pinned upstream downloads, never an
image copied from another host.

1. Build the source image with `containers/tools/codeql/build-source-image.sh`. Run the runner's
   `inventory` action against `assets.lock.json`. Then refresh its tag binding in the ignored
   `deploy/dagster/host-pins.toml` with `appsec-review update-image-pins --write`;
   do not put the machine-specific image ID in the asset lock or tracked configuration.
2. Rebuild any build-environment image a CodeQL build profile uses, for example
   `python3 containers/build.py build audit-buildenv-rust-wasm`, which ships `rust-src` for the
   Rust extractor (see [`../../buildenv/rust-wasm/README.md`](../../buildenv/rust-wasm/README.md)).
   Refresh that tag's host binding. A `preinstalled_runtimes`
   entry in the host-pins file bound to the old `build_image_id` no longer matches.
   Remove it or re-declare it; with no
   entry the new image derives under `preinstalled_undeclared = "derive"` and fails under `"fail"`.
3. When a graph-export pack, `columns.json` or `catalog.json` changes, recompute the pack tree
   hashes in `assets.lock.json` `export_query_packs` and in the matching `appsec-review.toml`
   `export_queries` blocks, following
   [`rules/codeql-graph-export/README.md`](../../../rules/codeql-graph-export/README.md#changing-the-pack-or-catalog).
   Then update `jobs.job_codeql_analysis.settings.asset_lock_sha256`. When `codeql_runner.py`
   changes, bump `review_policy.releases.codeql_runner`. The shared compile-cache volume is keyed
   by the declared CodeQL release and runtime user only, so a runner release does not cold the
   cache; a CodeQL release change does. After an image/release or graph-export/custom QL change,
   use `scripts/compile-codeql-queries.sh` before an authorized review. It compiles only the
   registry's `warm = true` packs, serially; do not warm the already precompiled standard or
   licensed CERT suites.
4. Run the offline contract tests (`tests/test_codeql_export_runner.py`). The following live tiers
   are separate, explicitly requested manual validation, not an automatic documentation or repair gate:

   ```text
   .venv/bin/python -m pytest -q tests/live/test_codeql_graph_export_live.py \
     tests/live/test_codeql_graph_export_<language>_live.py
   ```

   They skip when the pinned source image is not available locally. They take 13-35 minutes each
   on a cold compile cache. The Swift tier always skips on Linux. Refresh live recordings and
   expectations as described in the pack README; never hand-edit a live recording.
