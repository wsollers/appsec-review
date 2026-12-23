---
title: "Reusable ESBMC tooling image"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Reusable ESBMC tooling image

`appsec-review/tool-esbmc:8.9` packages the upstream ESBMC 8.9 **linux/amd64** release. ESBMC is
a bounded model checker for C and C++ with a Clang front end, so it reads C++11 through C++20
sources that [`tool-cbmc`](../cbmc/README.md) rejects. The image needs no pipeline, credentials,
services or repository checkout at runtime.

The catalog entry is enabled and marked `manual`: `build --all` and image-pin verification skip
it, so a host that has not built it is not blocked. Results are conditional on the harness,
assumptions, selected properties, library models and unwind bounds. They are not proofs about the
original program and carry no Lean proof authority.

## Contents

- `/usr/bin/esbmc`, the release executable with its debug symbols removed. The digest of the
  executable as published is in `/usr/share/doc/esbmc/UPSTREAM-SHA256`.
- The solvers bundled in that executable: Bitwuzla (the default), Boolector, cvc5 and Z3.
  MathSAT and Yices are not freely usable; the build fails if either is present.
- Ubuntu 24.04 C and C++ headers and Python 3.12.

ESBMC carries its own simplified C and C++ library models and uses them instead of the installed
headers by default. The headers are for `--no-abstracted-cpp-includes` and
`--mix-cpp-host-headers`, which parsed fewer real files than the models in our survey.

## Limits that affect a "safe" result

- The library models are simplified. A property that depends on allocation, iterator invalidation
  or exact container capacity may not match the real library.
- Upstream documents constructor and destructor ordering defects that can make an incorrect
  program verify.
- There are no models for `<ranges>`, `<format>` or coroutines.
- With an unwind bound below the loop count, a real defect's own property can be reported
  `PASSED` while only the unwinding assertion fails. Read an unwinding failure as an incomplete
  search, not as a defect and not as a pass.
- A function without a body returns any value and has no side effects.
- An assumption that nothing satisfies makes every property pass.

## Build

From the repository root on Linux or WSL, with Python 3.11+ and Docker:

```bash
python3 containers/build.py --validate-only
python3 containers/build.py build tool-esbmc
```

The builder downloads about 325 MB, verifies exact size and SHA-256, and runs
[`acquire_assets.sh`](acquire_assets.sh) if the dependency cache is absent. That script resolves
the closure in [`packages.manifest`](packages.manifest) from signed Ubuntu snapshot
`20261015T070000Z`. The Docker build then installs only from those local inputs, with networking
disabled.

To let a review use the image, pin it after building:

```bash
appsec-review update-image-pins --include-manual --write
```

## Use with another project

Run this from the other project's root, replacing `harness.cpp` and `check` with its harness file
and entry function:

```bash
mkdir -p esbmc-output
status=0
docker run --rm --init --network none --read-only \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
  --cpus 2 --memory 4g --pids-limit 256 \
  --tmpfs /tmp:rw,nosuid,nodev,size=1g \
  --mount "type=bind,src=$PWD,dst=/workspace,readonly" \
  --mount "type=bind,src=$PWD/esbmc-output,dst=/scratch" \
  appsec-review/tool-esbmc:8.9 \
  timeout --signal=TERM --kill-after=5s 600s \
  esbmc /workspace/harness.cpp --std c++17 --function check --unwind 16 \
    --multi-property --overflow-check --generate-json-report --color never \
  > esbmc-output/result.txt || status=$?
printf 'ESBMC/container exit status: %s\n' "$status"
```

| Exit status | Meaning |
|---|---|
| 0, `VERIFICATION SUCCESSFUL` | No selected property failed within the bounds. |
| 1, `VERIFICATION FAILED` | At least one property failed. Inspect each row: a failed `unwinding assertion` means the bound was too small. |
| 6 | The input was not checked: parse error, conversion error, missing entry function, missing file, or memory limit. The message says which. |
| 124 or 137 | The caller's timeout, or the container's memory limit. |

Only 0 and 1 are verification results. Keep the command, inputs, image identity, bounds and
property rows together.

## Explicit image checks

These container checks are separate from unit tests and do not run a review:

```bash
python3 containers/build.py smoke --functional tool-esbmc
python3 containers/build.py security tool-esbmc
```

The functional fixture checks a C and a C++17 harness, their failing twins with counterexample
steps, and a loop whose bound is too small. It validates exit codes, verdicts and property rows.
Fixtures and the checker are mounted, never baked into the image.

## Updating and licensing

Select an exact upstream release, confirm that its bundled solvers still exclude MathSAT and
Yices, and update `assets.lock.json` and the version in `Dockerfile`, `tool.toml` and
`catalog.toml`. Reacquire the package closure, record its size, SHA-256 and `packages.manifest`,
then build and check the image. Never relock different bytes merely to silence a failure.

ESBMC is Apache-2.0 with BSD-4-Clause parts inherited from CBMC. Its notices and those of the
bundled solvers and Boost are in `/usr/share/doc/esbmc/`; Ubuntu packages keep
`/usr/share/doc/*/copyright`. The executable links LGPL libraries (GMP and libpoly), so
redistribution must meet the LGPL's terms as well.
