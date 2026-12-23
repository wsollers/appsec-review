---
title: "Reusable KLEE tooling image"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Reusable KLEE tooling image

`appsec-review/tool-klee:3.3` packages KLEE 3.3 for **linux/amd64**, built from source against
LLVM 18.1.3. KLEE runs LLVM bitcode with symbolic inputs: it follows each feasible path of a
harness, reports the errors it reaches and writes an input that reproduces each one. No job uses the
image. It needs no pipeline, credentials, services or repository checkout at runtime.

The catalog entry is enabled and marked `manual`: `build --all` and image-pin verification skip it.
A result covers only the paths KLEE finished for one harness. It is not a proof about the original
program and carries no Lean proof authority.

Upstream's own container copies prebuilt `ghcr.io/klee` layers and gives its user passwordless
`sudo`, so this image does not use it.

## Contents

- `/opt/klee/bin/klee`, `ktest-tool` and `klee-stats`, with Z3 as the only solver.
- klee-uclibc 1.4 (`--libc=uclibc`), the POSIX runtime (`--posix-runtime`) and the UBSan runtime
  (`--ubsan-runtime`).
- libc++ 18.1.3 as bitcode (`--libcxx`) with its headers in `/opt/klee/libcxx/include`, and support
  for C++ exceptions.
- Clang and LLVM 18.1.3 as `clang-18`, `clang++-18`, `llvm-link-18` and the other LLVM tools, C and
  C++ headers, and Python 3.12.

## Limits that affect a "no error" result

- **KLEE exits 0 even when it finds errors.** Read the `*.err` files in the output directory.
- A search that stopped early also looks clean. Nothing is known about the paths behind an `*.early`
  file or a nonzero `partially completed paths` count, whether a time, memory or depth limit caused it.
- A call to a function without bitcode runs the real function with concrete values, or ends the path
  if an argument is symbolic. KLEE prints `calling external:` once per function. The other values that
  function could return are never explored.
- KLEE has no thread support. `std::mutex` works because its calls run natively, but a path that
  starts a thread does not model the other thread.
- Without `--ubsan-runtime` and a `-fsanitize=` flag at compile time, KLEE does not report signed
  overflow.
- **KLEE misses an overrun from one struct member into the next.** It checks accesses against the whole
  allocated object. In a test on this image it accepted a loop and a `memset` that ran two bytes past
  a member, and reported the `memset` only once it left the object. State the member's size as a
  `klee_assert` in the harness.
- KLEE rounds symbolic floating-point values to concrete ones.
- Only 64-bit programs are supported.

## What it can run

One load test ran KLEE on two source files of the Smoke C++ target that `tool-esbmc` cannot read,
because of their JSON and HTTP libraries. Each harness was written by hand, included the whole source
file and called one ordinary function:

| | Game server file | Camera app file |
|---|---|---|
| Library | nlohmann-json 3.11.2 | cpp-httplib 0.11.4, its parameter map only |
| Symbolic input | the type of one JSON value, two characters, a number from -9 to 99 | up to two parameters of one character each |
| Paths finished | 9 of 9 | 157 of 157 |
| Total time | 32 s | 100 s |
| Out-of-bounds read added to the harness | reported | reported |

- "All paths" holds for those small inputs only. It shows that KLEE can run such code, not that the
  files have no defects.
- **cpp-httplib's own code was not covered.** The Debian package has only declarations in its header,
  so its server, client, request and response methods have no bitcode. A function that calls them
  needs stubs, or the library compiled to bitcode. No request handler was tested.
- Mutex and condition-variable calls and one terminal `ioctl` ran natively.
- Loading took about 20 s of each run before the first path started. A harness without such libraries
  loads in a few seconds.
- No job uses KLEE because a job would first have to generate the harnesses. Loading the code is not
  the obstacle.

## Build

From the repository root on Linux or WSL, with Python 3.11+ and Docker:

```bash
python3 containers/build.py --validate-only
python3 containers/build.py build tool-klee
```

The builder verifies the exact size and SHA-256 of every source archive and runs
[`acquire_assets.sh`](acquire_assets.sh) if the package cache is absent. That script resolves the
runtime and build closures in [`packages.manifest`](packages.manifest) from signed Ubuntu snapshot
`20261015T070000Z`. The Docker build then compiles klee-uclibc, libc++ and KLEE from those local
inputs with networking disabled. Only the runtime closure and `/opt/klee` reach the final image.

libc++ keeps its thread support, unlike the build upstream KLEE uses, because `std::mutex` does not
exist without it. libc++abi is built without threads: otherwise the first exception goes through
`pthread_once`, whose callback KLEE would hand to native code.

## Use with another project

Run this from the other project's root, replacing `harness.cpp` with its harness. The harness marks
its inputs with `klee_make_symbolic` and states limits with `klee_assume` and `klee_assert`:

```bash
mkdir -p klee-output
docker run --rm --init --network none --read-only \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
  --cpus 2 --memory 4g --pids-limit 256 \
  --tmpfs /tmp:rw,nosuid,nodev,size=1g \
  --mount "type=bind,src=$PWD,dst=/workspace,readonly" \
  --mount "type=bind,src=$PWD/klee-output,dst=/scratch" \
  appsec-review/tool-klee:3.3 bash -euc '
    clang++-18 -std=c++17 -nostdinc++ \
      -isystem /opt/klee/libcxx/include/c++/v1 -I /opt/klee/include \
      -emit-llvm -c -g -O0 -Xclang -disable-O0-optnone /workspace/harness.cpp -o harness.bc
    timeout --signal=TERM --kill-after=5s 600s \
      klee --output-dir=run --libc=uclibc --libcxx --max-time=540s --max-memory=3000 harness.bc'
ls klee-output/run/*.err klee-output/run/*.early 2>/dev/null || true
```

The output directory (`run` here) must not exist yet. A program with several source files is linked
first with `llvm-link-18`.

| Output | Meaning |
|---|---|
| `KLEE: done: completed paths = N` | Paths that ran to a normal exit. |
| `KLEE: done: partially completed paths = N` | Paths that ended in an error or were stopped early. |
| `testNNNNNN.<type>.err` | An error on that path, for example `ptr` (invalid memory access), `overflow`, `assert`, `abort`, `external` or `exec`. |
| `testNNNNNN.early` | The path was stopped by a limit. |
| `testNNNNNN.ktest` | The input for that path. Read it with `ktest-tool`. |

`external` and `exec` errors are usually limits of KLEE rather than defects in the program. Keep the
command, inputs, image identity, limits, `info`, `warnings.txt` and `messages.txt` together.

## Explicit image checks

These container checks are separate from unit tests and do not run a review:

```bash
python3 containers/build.py smoke --functional tool-klee
python3 containers/build.py security tool-klee
```

The functional fixture runs a C harness with klee-uclibc, a UBSan harness and a C++17 harness with
libc++, an exception and a mutex. Each has a twin with a known error, and one search is cut short on
purpose. The checker reads the path counts and result files, because the exit status is always 0.
Fixtures and the checker are mounted, never baked into the image.

## Updating and licensing

Select an exact upstream release and the LLVM version it supports, and keep libc++ at the LLVM
version of the pinned Ubuntu packages. Update `assets.lock.json` and the version in `Dockerfile`,
`tool.toml` and `catalog.toml`. Reacquire the package closures, record their size, SHA-256 and
`packages.manifest`, then build and check the image. Never relock different bytes merely to silence
a failure.

KLEE is under the NCSA licence, klee-uclibc under LGPL-2.1, LLVM and libc++ under Apache-2.0 with
LLVM exceptions, and Z3 under MIT. The notices are in `/opt/klee/doc/`; Ubuntu packages keep
`/usr/share/doc/*/copyright`. klee-uclibc becomes part of any program linked with `--libc=uclibc`, so
redistributing such bitcode must meet the LGPL's terms.
