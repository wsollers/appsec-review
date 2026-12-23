---
title: "Build environments"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_image_pin_verification", "job_language_build", "job_project_build"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Build environments

Each Linux build environment is a language-only, non-root (`10001:10001`) image used by
`job_project_build` and `job_language_build`. None inherits the archived native-analysis omnibus or
carries MCP/LSP payloads; analysis tooling lives in its own images.

The default-enabled [static environment-analysis job](../../docs/operations/build-environment-analysis.md)
does not build or change these images. Accepted developer-script and Dockerfile declarations are
advisory source facts, never compiler-default, installed-SDK or native-target proof. This V2 source
change adds no image/profile asset pins, acquisition, provisioning or host probes.

| Catalog id | Directory | Toolchain | Build profiles |
| --- | --- | --- | --- |
| `buildenv-native-toolchain` | `native-toolchain/` | gcc/g++ 13.3, clang/wasm-ld 18.1, make, pkg-config, python3, strace; build drivers CMake 3.28, Ninja 1.11, Meson 1.3, Autotools 2.71, libtool 2.4.7 (T-058) | base of the six native-toolchain families below |
| `audit-buildenv-cpp` | `cpp/` | nothing more; clang is the default `CC`/`CXX` | `native` |
| `audit-buildenv-msvc` | [`msvc/`](msvc/README.md) | private Windows Server Core, VS Build Tools and Windows SDK under `ContainerUser` | opt-in [Windows native lane](../../docs/operations/windows-msvc-build.md); separate daemon |
| `audit-buildenv-go` | `go/` | + Go 1.23.1, `GOTOOLCHAIN=local` | `go` |
| `audit-buildenv-python` | `python/` | + Python 3.12.3 headers, pip 24.0, venv | `python` |
| `audit-buildenv-php` | `php/` | + PHP 8.3.6 CLI/dev (phpize, php-config), Composer 2.7.1 | `php` |
| `audit-buildenv-rust-wasm` | `rust-wasm/` | + hash-locked Rust 1.90.0 with wasm32-unknown-unknown and wasm32-wasip1 | `rust`, `wasm` |
| `audit-buildenv-typescript` | `typescript/` | + hash-locked Node 22.23.3 (npm 10.9.9), pnpm 9.15.9, Yarn 1.22.22; node-gyp uses the shared compiler | `node` |
| `audit-buildenv-java` | `java/` | OpenJDK 21, hash-locked Maven 3.9.9, Gradle 8.9, Kotlin 2.0.21; strace, python3 | `java` |
| `audit-buildenv-android` | `android/` | JDK 17, Gradle 8.9, Android SDK 35 (Build Tools 35.0.0, platform-tools) | `android` |
| `audit-buildenv-dotnet` | `dotnet/` | .NET SDK 8.0.131 and 10.0.112, hash-locked linux-x64 8.0.31 apphost pack; strace, python3 | `dotnet` |

The C/C++, Go, Python, PHP, Rust/WebAssembly and Node/TypeScript images build `FROM` the shared
native toolchain (see `native-toolchain/README.md`), so those families compile C/C++ with the same
compiler identity. The Java, Android and .NET images do not: Java and .NET start from the
digest-pinned `ubuntu:24.04` image and Android from a digest-pinned `eclipse-temurin:17-jdk-noble`
image, each installing exact-version apt packages (including the same `strace` 6.8 and `python3`
3.12.3 the build capture uses) plus hash-locked release archives. Apt packages are pinned to exact
Ubuntu 24.04 versions; downloaded release assets are listed with their size and SHA-256 in an
`assets.lock.json` and verified before use.

The shared native toolchain, its six derived family images, Java and .NET use Ubuntu's
`20261015T070000Z` signed archive snapshot: the live archive no longer retains every pinned
package version. The three parent Dockerfiles bootstrap HTTPS certificate trust from the same
digest-pinned Python image used by `base-python`, then install the original pinned Ubuntu
certificate package. TLS checks and APT signature verification remain enabled. Snapshot selection
is inherited by the native toolchain's family images; package versions and asset hashes are
unchanged. Updating this archive date requires rebuilding and checking all affected families.

Build them in dependency order (the builder orders them by `dependencies` and builds a missing dependency first):

```sh
python3 containers/build.py build buildenv-native-toolchain audit-buildenv-cpp audit-buildenv-go \
  audit-buildenv-python audit-buildenv-php audit-buildenv-rust-wasm audit-buildenv-typescript \
  audit-buildenv-java audit-buildenv-android audit-buildenv-dotnet
python3 containers/build.py smoke buildenv-native-toolchain audit-buildenv-cpp audit-buildenv-go \
  audit-buildenv-python audit-buildenv-php audit-buildenv-rust-wasm audit-buildenv-typescript \
  audit-buildenv-java audit-buildenv-android audit-buildenv-dotnet
```

## Profile image pins

`appsec-review.toml` declares each build profile's tag
(`[jobs.job_project_build.settings.profiles.<family>]`). The ignored, host-owned
`deploy/dagster/host-pins.toml` supplies its local Docker image ID before typed configuration
validation. The resolved configuration freezes that binding. A run resolves the tag and refuses
to build when the local ID differs from the pin.

The id is produced by building the image on the host that runs reviews and reading
`docker image inspect <tag> --format '{{.Id}}'` (`build.py build` also records it as `digest` in its
summary). It is not reproducible across hosts: apt archive state, layer timestamps and builder
metadata all change the id even when the Dockerfile and pins are identical. Pins are therefore
host-local (owner decision, 2026-10-15): images move forward, results are never compared across
hosts, slight container drift between hosts is acceptable, and a changed pin means rerunning, not a
defect (see [Moving forward, not reproducing](../README.md#moving-forward-not-reproducing)). Asset
locks record the SHA-256 of the downloaded inputs a working build used; when upstream moves,
re-acquire and record the new hash. After rebuilding and smoking an image,
`appsec-review update-image-pins --write` validates and atomically updates the host-pins file,
not the tracked configuration, catalog or asset locks (see
[`../../docs/operations/image-pin-verification.md`](../../docs/operations/image-pin-verification.md))
on the review host. `BuildContainerExecutor` refuses an unsigned build image when
`[signing] image_enforcement = "required"` (opt-in, disabled by default); signing procedures are
in [`../../docs/operations/signing.md`](../../docs/operations/signing.md).
The pipeline does not rebuild these catalog images or rewrite host pins. It can derive
per-recipe project images through the commissioned image builder, including network-enabled
dependency provisioning. `job_image_pin_verification` fails a review whose local images no
longer match their frozen pins. A recipe change needs a host rebuild and a refreshed host
binding before execution, not a committed machine-specific image ID.

The Rust/WebAssembly image backs both the `rust` and `wasm` profiles; one host tag binding supplies
both resolved profile IDs.

## Still deferred

The former `audit-buildenv-cpp-resolute` variant remains deferred in the catalog.
