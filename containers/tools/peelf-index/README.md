---
title: "peelf-index image for Windows"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_linked_binary_index"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# peelf-index image for Windows

[`job_linked_binary_index`](../../../docs/operations/job_linked_binary_index.md) runs the tool `peelf-index` in this image. It has
Windows Server Core, a pinned Python and the tool, and nothing of the review itself. It isn't in `containers/catalog.toml` and
`containers/build-all.sh` doesn't build it.

The tool comes from [exe_viewer](https://github.com/wsollers/exe_viewer) as a ZIP with `bin\peelf-index.exe`. Nothing downloads it.
Copy it to the Windows host and give the script its hash, which must come from whoever built it:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File containers/tools/peelf-index/build-image.ps1 -ToolZip <zip> -ToolZipSha256 <hash>
```

The script needs a running Docker with Windows containers and the network `appsec-build-offline`, which
[`build-windows-source-image.ps1`](../codeql/README.md) makes if it's missing. The base image is chosen by the Windows version of
the host, and Docker fetches it if it isn't there; `-BaseImage` takes another one. Python is downloaded and checked. `-StageDirectory`
names a folder to keep it in, otherwise the script uses a temporary one and removes it.

The build starts the tool once with `--version`. At the end the script prints `docker_image`, `docker_image_id` and
`tool_sha256` for the settings of the job. A new version of the tool needs a new image and these three settings, nothing else, as long
as its schema is 3.
