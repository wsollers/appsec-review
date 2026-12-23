---
title: "native-cpp-packages tool image"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_lean_model_generation"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# native-cpp-packages tool image

`appsec-review/tool-native-cpp-packages:1.0.0` is `appsec-review/tool-native-cpp:1.0.0` with a few more
library packages. A target can contain several C++ projects that compile the same file. The review builds one
of them. [`job_lean_model_generation`](../../../docs/operations/job_lean_model_generation.md) configures the
others, without building them, and compares their code with the modelled code. A project that asks for a
package the image doesn't have can't be configured, and its code then counts as not compared.

## Use

The job uses this image only if the configuration names it:

```toml
[jobs.job_lean_model_generation.settings]
other_projects_tool_id = "tool-native-cpp-packages"
```

An empty value, the default, means the normal image. The main build, the models and the comparisons with the
binary always use `tool-native-cpp`. Nothing is ever installed during a review.

## Packages

All of them come from the Ubuntu 24.04 snapshot `20261015T070000Z`, the same one as the base image, so no
library of the base image changes. `assets.lock.json` pins size and SHA-256 of each file.

| Package | Version | Found by |
| --- | --- | --- |
| `libcpp-httplib-dev`, `libcpp-httplib0.14t64` | 0.14.3+ds-1.1build2 | `pkg-config`, CMake |
| `nlohmann-json3-dev` | 3.11.3-1 | `pkg-config`, CMake |
| `libturbojpeg0-dev`, `libturbojpeg` | 1:2.1.5-2ubuntu2 | `pkg-config` |
| `libzip-dev`, `libzip4t64` | 1.7.3-1.1ubuntu2 | `pkg-config`, CMake |
| `libbrotli-dev` | 1.1.0-2build2 | needed by `cpp-httplib` |
| `libssl-dev` | 3.0.13-0ubuntu3.16 | already in the base image |

## What a comparison in this image shows

The versions and the compiler are those of this image. They are usually not the ones the project ships with:
its own Dockerfile may use another distribution, other package versions and `g++`. This can't make different
code look the same. The modelled build has no code from these packages, so a function that uses some comes out
as different. For a library that both builds use, such as OpenSSL, the job also compares the library file.
A function that comes out as the same is the same source, compiled with the project's own macros and options.

## Build

`containers/build.py` downloads the packages and checks them; the build itself has no network access.

```bash
python3 containers/build.py build tool-native-cpp-packages
python3 containers/build.py smoke tool-native-cpp-packages
appsec-review update-image-pins --include-manual --write
```

The image is `manual = true`, so `build --all` skips it and `job_image_pin_verification` doesn't require it.
If the configuration names it and it is missing, the job records a gap and treats the other projects as not
compared. `build` uses the existing base image and doesn't rebuild it.
