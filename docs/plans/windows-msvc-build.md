---
title: "Deliver native Windows/MSVC builds"
kind: "architecture"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_debug_symbol_indexing", "job_image_pin_verification", "job_language_build", "job_project_build"]
last reconciled: "ea03df9695991eafe37065717624278af845a74c"
---
# Deliver native Windows/MSVC builds

T-041, T-042 and T-043 cover the executor, Windows tooling and capture. The first
deliverable is a single admitted Visual C++ project producing a Windows x64 PE
and native PDB. This is a build capability, not a change to the review host OS.

```mermaid
flowchart LR
    settings["Operator's frozen MSVC profile"] --> pins["Verify image on Windows daemon"]
    plan["Accepted graph and project descriptor"] --> project["job_project_build: select and bind"]
    pins --> project
    project --> language["job_language_build: dispatch once"]
    language --> worker["Disposable Windows container: MSBuild + cl.exe"]
    worker --> receipt["Validate result, PE and protected binlog"]
    receipt --> artifacts["Accepted language-build artifacts"]
    artifacts --> symbols["MSVC symbol lane: verify PE/PDB association"]
    worker -. "failed build or incomplete evidence" .-> gaps["Named gaps"]
```

1. **Authority.** Linux retains planning, admission, publication and indexing.
   Keep the existing graph and native family. Start with one captured `.vcxproj`
   declaring `Release|x64`; a nearby or unrelated solution, CMake project or
   managed project does not authorize an MSBuild command. Bind the descriptor
   hash, selected axes, configuration, target snapshot, run/attempt, and exact
   toolchain profile. Preserve ordinary Linux routing when the feature is off.
2. **Execution.** Use an operator-configured Windows Docker context separate
   from the Linux daemon, an immutable private Server Core/VS Build Tools image,
   Hyper-V isolation, no network, `ContainerUser`, no host mounts, bounded
   resources, and confirmed teardown. Neither raw PowerShell nor arbitrary
   recipe argv is a transport. The host-native developer runner is never the
   pipeline fallback. Keep the existing image signature policy.
3. **Evidence.** Build once into empty output/intermediate directories; return
   the protected MSBuild binary log and bounded, hash-verified files, not paths
   into a remote filesystem. Reject ambiguous paths, changed pins and stale or
   prebuilt products. Distinguish toolchain availability, compilation,
   observed commands, product identity and symbol match. Do not execute products.
4. **Publication.** Use existing job receipts, artifact roles and accepted
   handoffs. Preserve named gaps for blocked builds, unsupported variants and
   incomplete compiler capture. Do not turn a binlog or an installed `cl.exe`
   alone into proof every translation unit compiled. No CodeQL, sanitizer,
   exploit generation, replay or new model authority in this slice.
5. **Acceptance.** On an explicitly commissioned Windows worker, review the
   checked-in canary: exactly one authorized build, x64 PE and matching PDB,
   visible to the existing symbol consumer. Repeat with a changed pin and a
   missing SDK: no substitute compiler or accepted products. Exercise Linux and
   managed-project negative routing independently. Live acceptance is manual.

## Interfaces for the first slice

- `[jobs.job_project_build.settings.windows_msvc]` is disabled by default.
  When enabled it parses as `config.windows_msvc.WindowsMsvcProfile`. Only
  operator settings select the daemon, image, tool hashes, SDK and toolset.
- The prepared native dispatch identifies `image.executor_kind` as
  `windows-container` and carries `windows_msvc = {project, project_sha256,
  configuration, platform, profile}`. The project is a target-root-relative
  POSIX path, configuration is `Release`, platform is `x64`, and `profile`
  contains the seven typed profile fields (not `enabled`). Graph admission
  and the accepted dispatch must agree; metadata supplied by target source
  must never activate the executor.
- The Linux adapter `container_runtime.windows_msvc.build_msvc(profile, *,
  workspace, destination, project, project_sha256, request_identity,
  timeout_seconds)` consumes a verified source workspace and a fresh private
  destination. `request_identity` is a SHA-256 over the run/attempt, source,
  recipe and toolchain binding. Return a validated mapping with `status`
  (`SUCCEEDED` or `FAILED`), `gaps` (strings), `outputs` (destination-relative
  `path`, `sha256`, `size_bytes`), and `binlog` (same identity or null on
  failure). An unconfirmed teardown or invalid transfer must never return a
  successful result.
- In the disposable container the trusted image entry point consumes
  `C:\work\request.json` and `C:\work\src`. The request keys are `schema`
  (`appsec-review/msvc-request/1`), `request_identity`, `project`,
  `project_sha256`, `configuration`, `platform`, `toolset_version`,
  `sdk_version`, `cl_sha256`, `link_sha256`. It writes only deliverables for
  export to `C:\work\result`, with `result.json` carrying `schema`
  (`appsec-review/msvc-result/1`), `request_identity`, `status`, `gaps`,
  `outputs` and `binlog`. No absolute guest path is a published reference.
