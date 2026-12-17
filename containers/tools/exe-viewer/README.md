---
title: "exe-viewer tool image"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_detailed_finding_report", "job_post_build_security_assessment"]
last reconciled: "eb86ab6a86a3b519f8cff0c724a450545ecc7aa0"
---
# exe-viewer tool image

`appsec-review/tool-exe-viewer:1.1.0` is the headless binary dissection and code-flow graph tool
image declared by `tool-exe-viewer` in [`containers/catalog.toml`](../../catalog.toml). It builds
`FROM` `appsec-review/base-ubuntu:24.04`, which must exist locally first, and unpacks the
self-contained `peelf_viewer` Linux amd64 release archive together with its bundled LLVM C++
runtime libraries (`libc++.so.1`, `libc++abi.so.1`, `libunwind.so.1`). Its external release archive
is pinned by exact byte size and SHA-256 in `assets.lock.json` and is fetched into the ignored
`downloads/` directory before the offline image build.

Target binaries and optional external debug symbol files are inspected statically in `--headless`
mode and are never executed.

## Upstream project and acquisition

- **Repository:** `https://github.com/wsollers/exe_viewer`
- **Pinned release (`v1.1.0`):** `https://github.com/wsollers/exe_viewer/releases/download/v1.1.0/peelf_viewer_1.1.0_linux_amd64.tar.gz`
- **Lock file:** [`assets.lock.json`](assets.lock.json) (enforces exact byte size and SHA-256)

Running `containers/build-all.sh build tool-exe-viewer` fetches and verifies the release archive
into `downloads/` automatically before building the image with `--network=none`. To modify or
rebuild `peelf_viewer` from source, clone `https://github.com/wsollers/exe_viewer` separately.

## Pipeline consumers and headless modes

`tool.toml` sets `static_adapter = false` (`output_bytes = 16777216`), so two dedicated pipeline
jobs invoke `peelf_viewer` through `ContainerExecutor` under `--network none` with a read-only
`/target` mount:

- **Post-build binary dissection ([`job_post_build_security_assessment`](../../../docs/operations/job_post_build_security_assessment.md)):**
  `peelf_dissection.py` runs `peelf_viewer --headless` over first-party ELF/PE/Mach-O/.NET build
  outputs to extract `--clr` (.NET ECMA-335 metadata and P/Invoke bindings), `--rtti` (MSVC and
  Itanium C++ class hierarchies and vtables), `--trace-to` (`peelf_trace/1` shortest entry-to-sink
  call chains with dominating branch guards), and `--dissect` (`peelf_dissection/1` per-function
  stack frame bytes, stack canary presence, local buffer frame offsets, and CFG guard summaries).
  Dissected functions are indexed as `BINARY_FUNCTION` (`asr:binary_function:<sha256>`) entities in
  `build_security` shards and surfaced downstream as `M*` rows in `PackageView`,
  `module_binary_dissection` in Independent Review Club Turn-1 context, `compiled_functions` in
  `PocBrief`, `compiled_binary_facts` in remediation planning, and automatic `binary-evidence`
  runtime-skill attachment.
- **Visual defect code-flow slices ([`job_detailed_finding_report`](../../../docs/operations/job_detailed_finding_report.md)):**
  when `alternate_cpg` lacks a function's `3b` call-fanout or `3c` control-flow graph blocks,
  `report.assemble` invokes batched `peelf_viewer --headless --graph fanout,cfg --symbols-file`
  (supplying `--debug-file` when external DWARF/PDB artifacts are bound) within
  `max_fanout_nodes` / `max_cfg_nodes`.

## Build

Run from the repository root. The launcher builds dependency images in order, fetches and verifies
the locked assets, runs the build with networking disabled, and writes logs under
`runs/container-builds/<run-id>/`:

```text
containers/build-all.sh build tool-exe-viewer
containers/build-all.ps1 build tool-exe-viewer
```

Equivalent direct build once the dependency images exist and `downloads/` holds the verified assets:

```text
docker build --network=none --pull=false --provenance=false --sbom=false \
  --file containers/tools/exe-viewer/Dockerfile \
  --build-arg TOOL_VERSION=1.1.0 \
  --tag appsec-review/tool-exe-viewer:1.1.0 containers/tools/exe-viewer
```

Run the startup smoke test:

```text
containers/build-all.sh smoke tool-exe-viewer
```
