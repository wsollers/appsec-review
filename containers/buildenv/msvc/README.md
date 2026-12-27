---
title: "Private MSVC x64 build image"
kind: "operations"
subsystem: "images and deployment"
status: "current"
jobs: ["job_image_pin_verification", "job_language_build", "job_project_build"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Private MSVC x64 build image

This is a recipe, not a redistributable image. It requires a dedicated, licensed
Windows container host with Hyper-V isolation, a compatible Windows Server Core
LTSC 2022 or LTSC 2025 **amd64 manifest digest**, and an approved offline **Visual Studio 2022
Build Tools (v143)** layout. No installer, layout, certificate, image pin, SDK or
Microsoft binary belongs in Git. Do not send this context to a public or shared
builder/cache or publish the image. `COPY layout/` retains licensed material in
an underlying layer even after setup removes `C:\layout`.

### Prepare and seal the offline inputs

On an authorized acquisition machine select a specific Build Tools 2022 servicing
release, obtain its `vs_buildtools.exe` from Microsoft, and verify its publisher
signature and release identity against your approved acquisition record. Do not
use a moving download URL as a pin. Example for SDK 22621 (PowerShell):

```powershell
$bootstrap = 'D:\approved\vs_buildtools.exe'
$layout = 'D:\sealed\vs2022-layout'
$sdk = 'Microsoft.VisualStudio.Component.Windows11SDK.22621'
$components = @('--add','Microsoft.VisualStudio.Workload.VCTools',
                '--add','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','--add',$sdk)
# Use fresh paths without spaces for bootstrapper argument arrays.
$p = Start-Process $bootstrap -PassThru -Wait -ArgumentList (@('--layout',$layout,'--lang','en-US','--wait') + $components)
if ($p.ExitCode -ne 0) { throw 'Layout acquisition failed' }
$p = Start-Process "$layout\vs_buildtools.exe" -PassThru -Wait -ArgumentList @('--layout',$layout,'--verify','--wait')
if ($p.ExitCode -ne 0) { throw 'Layout verification failed' }
```

Seal that vendor-verified layout on trusted storage. Treat its contents, not
just the bootstrapper, as executable installation inputs. On the trusted
acquisition machine create a file inventory **outside** the layout, recording
its SHA-256 in the private approval record, separately from the transfer:

```powershell
$root = (Get-Item -LiteralPath $layout).FullName.TrimEnd('\') + '\'
$inventory = @(Get-ChildItem -LiteralPath $layout -Force -Recurse | Sort-Object FullName | ForEach-Object {
    if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Links not allowed' }
    if (-not $_.PSIsContainer) {
        [ordered]@{ path = $_.FullName.Substring($root.Length); sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant() }
    }
})
$manifest = 'D:\sealed\layout.manifest.json'
[IO.File]::WriteAllText($manifest, (ConvertTo-Json -InputObject $inventory -Compress), [Text.UTF8Encoding]::new($false))
(Get-FileHash -LiteralPath $manifest).Hash.ToLowerInvariant()
```

The layout may contain a `certificates` directory, for a base image that lacks the
trust roots needed to check Microsoft signatures offline. `provision.ps1` installs
them before it runs the installer:

- `certificates\*.cer`: root certificates. Only the two Microsoft roots whose
  thumbprints are pinned in `provision.ps1` are accepted; any other file stops the build.
- `certificates\intermediates\*.cer`: intermediate certificates. Each must chain to
  one of those two roots.
- `certificates\crls\*.crl`: revocation lists, added to the machine stores.

Add these files before the inventory above is made, because the manifest covers them too.

### Build privately; read the actual pins without launching a target

On the commissioned daemon pre-stage the exact approved MCR base by digest.
Use a private builder with external egress blocked during installation, enough
Windows container scratch/layer storage for the full layout **and** install,
and trust roots valid for offline vendor signature verification. Do not disable
signature verification or install a root supplied by a target. Supply the
approved manifest digest from the separate record; do not freshly trust a hash
from the destination media. From a PowerShell operator shell at this repository
root, with the layout and manifest staged locally:

```powershell
$context = 'windows-msvc' # preconfigured dedicated Windows Docker context
$base = 'mcr.microsoft.com/windows/servercore:ltsc2022@sha256:<approved-amd64-manifest-64-hex>'
$manifestPin = '<approved-layout-manifest-64-hex>'
$tag = 'audit-buildenv-msvc:local' # local private name; no push step
$ctx = 'D:\private-build\msvc-context' # NEW directory, outside Git, restricted to operator
$layout = 'D:\sealed\vs2022-layout'
$sdk = 'Microsoft.VisualStudio.Component.Windows11SDK.22621'
if ($base -cnotmatch '\Amcr\.microsoft\.com/windows/servercore:ltsc(2022|2025)@sha256:[0-9a-f]{64}\z' -or
    $manifestPin -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Supply approved immutable identities' }
New-Item -ItemType Directory -Path $ctx -ErrorAction Stop | Out-Null
foreach ($name in @('.dockerignore','Dockerfile','worker.ps1','toolchain.ps1','ProjectInput.cs','provision.ps1')) {
    Copy-Item -LiteralPath "containers\buildenv\msvc\$name" -Destination $ctx -ErrorAction Stop
}
Copy-Item -LiteralPath 'D:\sealed\layout.manifest.json' -Destination $ctx -ErrorAction Stop
Copy-Item -LiteralPath $layout -Destination "$ctx\layout" -Recurse -ErrorAction Stop
docker --context $context build --pull=false --isolation=hyperv --memory=6g `
    --build-arg "SERVERCORE_BASE=$base" --build-arg "SDK_COMPONENT=$sdk" `
    --build-arg "LAYOUT_MANIFEST_SHA256=$manifestPin" --tag $tag $ctx
if ($LASTEXITCODE) { throw 'Private build failed' }

$id = docker --context $context image inspect --format '{{.Id}}' $tag
if ($LASTEXITCODE) { throw 'Missing image' }
$cid = docker --context $context create --isolation=hyperv --network=none --user=ContainerUser $id
if ($LASTEXITCODE) { throw 'Cannot create stopped inspection container' }
try {
    docker --context $context cp "${cid}:C:\msvc-worker\pins.json" "$ctx\measured-pins.json"
    if ($LASTEXITCODE) { throw 'Cannot read sealed pins' }
    $id
    Get-Content -Raw -LiteralPath "$ctx\measured-pins.json"
} finally {
    docker --context $context rm $cid
    if ($LASTEXITCODE) { throw 'Confirm inspection-container removal on the dedicated daemon' }
}
```

The inspection container is **never started**. The four measured fields are
`toolset_version`, `sdk_version`, `cl_sha256`, `link_sha256` for the installed
`Hostx64\x64` tools. The other three operator profile fields are `docker_context`,
`image_tag`, and Docker's measured `image_id` (not a registry manifest digest).
Retain the base/platform digest, layout approval, recipe revision, private
image identity and applicable image signatures according to local policy.
Do not grant trust merely because a recipe compiled. A fresh digest, layout,
or recipe needs fresh image measurements. No automatic provisioning or fallback.

### Build contract and limits

The outer executor owns admission, a stopped-container copy into empty
`C:\work` (`request.json` plus the **contents** of the snapshot under `src\`),
Hyper-V isolation, no networking/volumes, limits, teardown and independent
validation of the bounded export. The fixed entry point has no argv, consumes
the [versioned request](../../../docs/plans/windows-msvc-build.md), and runs
as `ContainerUser`. It checks the descriptor hash, image-sealed toolset/SDK,
required SDK files and both current tool hashes before MSBuild. The build child
receives a fresh allowlisted environment and fixed MSBuild global properties;
no inherited `CL`, `_CL_`, `LINK`, `PATH`, compiler selection or response file
selects tools or options.

Only a declarative, single-configuration `Release|x64` application is supported:
the three stock Microsoft C++ imports in order; literal, project-relative C/C++
items; optional basic compiler/language/link settings as specified by
`ProjectInput.Validate`. See the [canary](../../../deploy/windows/canary/canary.vcxproj).
Conditions, if present, must match the one supported axis. No arbitrary target,
MSBuild task, project reference, user property sheet, custom import, generator,
custom flags, wildcard, parent-relative path, solution, CMake or NuGet restore.
Automatic ancestor `Directory.Build.*` hooks, build response files, user
projects and vcpkg manifests checked by the reader are rejected. Only approved
source/header extensions from the project subtree and the validated project
element are staged; other files, prebuilt products and the original source
tree are never used as output directories. Unsupported builds are named gaps.
The compiler still processes **untrusted native source and headers**; this
grammar is not a sandbox for the compiler. Never substitute host execution,
mount a checkout, expose secrets or relax container isolation.

The worker calls MSBuild once with fresh, separate input/output/intermediate/
log directories, fixed target name, pinned full tool paths, no node reuse and
an image-selected binary logger (`ProjectImports=None`). It executes **no built
product**, never copies a target-supplied result/status or pre-existing binlog,
and does not accept a generic walk of matching files as build output. It checks
the fresh PE is an AMD64 PE32+ executable and the PDB has a native MSF header.
Only fixed, single-link, non-reparse files up to 64 MiB apiece are exported.
On a valid request, the protocol result is atomically installed at
`C:\work\result\result.json`. `outputs` contains `product.exe` and `product.pdb`
only on success; `binlog` identifies `msbuild.binlog`, or is null on failures
without an available log. Each reference has `path`, `sha256` and `size_bytes`.
A structured `FAILED` exits zero with no products; protocol failure exits
nonzero with no trustworthy export. Do not publish a result until the outer
executor has also verified transfer, hashes, identities and teardown.

The binlog is restricted evidence: it can include target data, diagnostic
messages and guest paths. Its presence does not attest individual compiler
commands, flags, translation-unit coverage or a matching PE/PDB GUID and age.
The success gap preserves that command-capture limitation; the symbol consumer
must establish the actual match. Live canary acceptance is separate, manual
and requires explicit authorization.

### Licensing and notices

This repository supplies only its own recipe and worker code. Microsoft
Windows, Visual Studio, MSVC and the Windows SDK are Microsoft products
subject to their respective terms. Before acquisition or use the operator must
verify host/container licensing, Build Tools and SDK entitlements, the right
to build the intended software and any proposed storage/redistribution rights.
Private use is not itself a license. Keep all vendor notices and licenses;
do not place license tokens, credentials or product keys in a Docker context,
image, repository, runtime request or binlog. Consult Microsoft's
[Visual Studio license directory](https://visualstudio.microsoft.com/license-terms/),
[Windows container licensing](https://learn.microsoft.com/en-us/virtualization/windowscontainers/images-eula),
and [offline layout guidance](https://learn.microsoft.com/en-us/visualstudio/install/create-a-network-installation-of-visual-studio?view=vs-2022).
