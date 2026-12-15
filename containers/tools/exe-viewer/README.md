---
title: "exe-viewer tool image"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_detailed_finding_report", "job_post_build_security_assessment"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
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
