---
title: "python base image"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# python base image

`appsec-review/base-python:3.12-bookworm` is the shared runtime base image declared by `base-python`
in [`containers/catalog.toml`](../../catalog.toml).

## Build

Run from the repository root. The launcher runs the build with networking disabled and writes logs
under `runs/container-builds/<run-id>/`:

```text
containers/build-all.sh build base-python
containers/build-all.ps1 build base-python
```

Equivalent direct build:

```text
docker build --network=none --pull=false --provenance=false --sbom=false \
  --file containers/bases/python/Dockerfile \
  --tag appsec-review/base-python:3.12-bookworm containers/bases/python
```

Run the startup smoke test:

```text
containers/build-all.sh smoke base-python
```
