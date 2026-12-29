---
title: "Build a native Windows x64 project with MSVC"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_debug_symbol_indexing", "job_image_pin_verification", "job_language_build", "job_project_build"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Build a native Windows x64 project with MSVC

The optional Windows build lane is for a standalone Visual C++ `.vcxproj`
declaring `Release|x64`. Linux still hosts Dagster. Windows availability is
an operator setting; target source, model output and `--compiler-target msvc`
cannot turn it on. The latter switch selects the PDB reader, **not** a compiler.

## Provision once, on a separate daemon

Use a Windows container engine capable of **Hyper-V isolation** and compatible
with the selected Server Core base. It can be on another machine. Do not
switch the daemon serving the Linux stack. The Windows host must be authorized
to receive the target source. Use an authenticated Docker context (SSH or
mutual TLS); never expose an unauthenticated Docker API. Make the named
context available to the actual executor and pin-inspection processes, not
just to your interactive shell. Credentials must not enter the build container.
For Compose, create the context in a dedicated Docker configuration directory
containing only that worker's context. Set `APPSEC_MSVC_CONTEXTS_DIR` in
`deploy/dagster/.env` to its absolute `contexts` subdirectory; lifecycle
start/reload mounts it read-only into **code-location only**. The overlay also points
`BUILDX_CONFIG` at `/tmp/.docker/buildx`, because Linux project image builds in the same
container need writable buildx state. A mutual-TLS
context keeps its private client material in that directory. Do not mount
your personal Docker configuration, SSH agent, home directory or credential
store. For host-side pinning and signing, point `DOCKER_CONFIG` at the
dedicated parent directory; leave the active context at `default` so ordinary
Linux tags resolve on the Linux daemon. Only calls for the Windows profile
pass `--context`. Restricted execution modes that cannot admit the remote
engine must refuse the build; do not disable those controls to force a run.

Follow the [private image instructions](../../containers/buildenv/msvc/README.md)
to build `audit-buildenv-msvc:local` on that daemon and measure the installed
toolset, SDK, `cl.exe` and `link.exe`. The operator supplies a licensed Visual
Studio Build Tools layout and pinned Windows base; the application does not
obtain or redistribute them. `containers/build.py build --all` is the Linux
builder and intentionally does not build this image. Windows 11 Home with
only the unsandboxed developer runner is **not** a replacement.

The direct Linux executor requires procfs and `prlimit`, a private native Linux
staging filesystem, and a Windows daemon with a disconnected `none` network.
Each worker requests two CPUs, 4 GiB memory and a 20 GiB writable layer.
The adapter checks isolation before copying source. It bounds the snapshot
at 8,192 entries, 256 MiB total and 64 MiB per file; builds requiring more
do not silently run with relaxed limits. The native-engine broker does not
currently admit an additional Windows daemon. Use a commissioned deployment
that supports this executor, not an ambient Docker fallback.

## Freeze the profile

In the operator's base configuration, replace the disabled section below with
actual local measurements. These example values are placeholders, not pins:

```toml
[jobs.job_project_build.settings.windows_msvc]
enabled = true
docker_context = "review-windows"
image_tag = "audit-buildenv-msvc:local"
toolset_version = "<installed VCToolsVersion, e.g. 14.44.35207>"
sdk_version = "<installed Windows SDK version, e.g. 10.0.26100.0>"
cl_sha256 = "<64 lowercase hex characters>"
link_sha256 = "<64 lowercase hex characters>"
```

Use a Windows-specific tag not used by a Linux image. With the **same base
configuration**, run `appsec-review update-image-pins`, review the proposed
observations, then `appsec-review update-image-pins --write`. The updater
inspects the tag on `review-windows` and supplies `image_id` from the ignored
host-pins file. Do not paste a machine-specific Docker ID into the tracked
recipe. If launch signing is required, use the existing
[image signing procedure](signing.md) for the frozen image. Do not disable
enforcement to admit a new toolchain. Start a new authorized run for changed
pins; existing run snapshots do not change.

## First acceptance

Prepare a clean, operator-owned Git target under `targets/` containing
**only** `deploy/windows/canary/main.cpp` and `deploy/windows/canary/canary.vcxproj`
at its root. Do not copy the neighboring CMake file: this acceptance is for
the standalone MSBuild build point. Use the normal [review startup](review-startup.md)
procedure and select `--compiler-target msvc`. Check the invocation and outputs against
the [acceptance criteria](../plans/windows-msvc-build.md). Verify:

1. The accepted project dispatch names the captured descriptor and its hash,
   `Release|x64`, the Windows executor and the expected image.
2. The build returns a protected MSBuild binary log and newly produced x64
   PE/native PDB files. The transport checks the pair's GUID and age before
   publication and confirms removal of the worker. A clean process exit or a binary present in the input
   tree does not establish a build. No produced program is run.
3. With `--compiler-target msvc`, the symbol job can associate the **accepted**
   PE and PDB by identity, not merely by basename. A missing/mismatched PDB,
   partial compiler capture, unavailable reader or missing toolchain is
   reported separately from the build result.

Use `enabled = false` alone to turn the feature off for new runs. Linux native
and managed .NET jobs retain their existing profiles. Solution-wide builds,
Win32/ARM64, legacy VCBuild, dependency downloads, arbitrary batch commands,
ASan runtime testing and Windows CodeQL tracing are not part of this executor.
For a solution or another build that needs its own script, use a
[Windows build script](job_project_build.md#windows-build-script-declarations-and-imported-codeql-runs);
it also captures a CodeQL database.
The [developer canary runner](../architecture/windows-host-runner.md) is a
separate diagnostic and must not be used as evidence of pipeline acceptance.
