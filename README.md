# appsec-review

Evidence-backed application-security review orchestration. A review runs a deterministic graph of
semantic jobs (intake, catalog, analysis planning, builds, static and compiled analysis, CodeQL,
evidence collection) against a local target checkout. Every job writes immutable receipts under
`runs/<run-id>/`. Missing, skipped, or failed coverage is recorded as a named gap, never as a clean
result.

For a one-page view of how a run works, from acquiring a pinned target to the final report, start
with [`docs/overview.md`](docs/overview.md).

For Windows C++ targets, see [building with native MSVC](docs/operations/windows-msvc-build.md).
The opt-in build lane uses a separately provisioned Windows worker. Installing Visual Studio
on the review host or selecting the PDB reader does not enable it.

The repository is mid-rebuild. Repository-agent rules live only in [`AGENTS.md`](AGENTS.md), which
governs. [`docs/agent-reader.md`](docs/agent-reader.md) is navigation for agents and adds no rules;
the architecture index is [`docs/architecture/README.md`](docs/architecture/README.md).

The upgraded job JSON contract, native scanner provenance, migration rules, and offline JSON
Schema are documented in [job interchange](docs/architecture/job-interchange.md).
Admission, execution, and coverage are separate; scanner observations are not confirmed findings.

The [final report](docs/operations/final-report.md) publishes report `/4` with radar `/2` plus
streamlined visual `Candidate A`, `Candidate B`, and `Candidate C` executive reports, while
[`job_detailed_finding_report`](docs/operations/job_detailed_finding_report.md) pairs each
confirmed defect with `3a`/`3b`/`3c` code-flow diagrams and post-run efficacy archival emits
target-grouped Run-over-Run and Known-Smoke Effectiveness reports.
Unknown exposure, inspection and corroboration remain `null` with reasons (**N/A** in renderings),
not measured zero. Protected [dossiers](docs/operations/dossier-publication.md) preserve accepted
evidence and exact-edit patch references without inventing paths, guard conclusions or fix verification.

For a completed smoke benchmark, use the offline [decision-quality report](docs/operations/smoke-scorecard.md#decision-quality)
to compare location matches with independent judgments. It keeps unsupported conclusions,
justified abstentions and unassessed cases separate, with team attribution, request outcomes
and reported usage. [Paired comparisons](docs/operations/smoke-scorecard.md#paired-decision-comparison)
show gains and losses together, preserve shared answers and distinguish unavailable evidence
from an adverse decision. The operator supplies the key after publication; no review job sees it.

The [CBMC bounded-analysis job](docs/architecture/cbmc-bounded-analysis.md) uses the reusable,
host-pinned tooling image to explore accepted C/C++ scanner seeds before review indexing.
Its counterexample candidates and bounded passes are conditional review context, never automatic
confirmation or dismissal. [Operations and budgets](docs/operations/job_cbmc_analysis.md).

Build discovery now separates the recipe-independent whole-bundle **graph/2** from immutable,
recipe-bound selection/refinement receipts. Null recipes remain accepted planning unknowns, not
execution authority. Windows/Linux x64 intent and project-declared mobile facts do not substitute
for compiler, selected-member, product-role or effective-input proof. Cached builds and resumed
work must re-admit those receipts before reuse or reconstruction. See
[build topology and iterations](docs/architecture/build-topology-and-iterations.md).
The default-enabled [static environment producer](docs/operations/build-environment-analysis.md)
now precedes planning in both review composites. Proposal/3 supports bounded additional evidence,
explicit abstention and complete-only caches; Unity/container declarations use the same source
compiler without becoming target-selection or image/compiler proof. Graph/1 publications remain
readable and indexed for audit, not executable or reusable as graph/2. Detached replay binds the
actual prepared image and exact recipe to immutable compiler evidence before reconstruction or
executor resolution. This source candidate is not newly accepted: it establishes neither live
acceptance, acquired compiler metadata, new images nor builder provisioning. Exact-SHA verification
and remaining gaps belong to the source handoff, not historical test counts.

## Contents

- [What you need](#what-you-need)
- [Platform choice](#platform-choice)
- [Setup on Linux](#setup-on-linux)
- [Setup on Windows through WSL 2](#setup-on-windows-through-wsl-2)
- [Setup on native Windows](#setup-on-native-windows)
- [Download the acceptance target](#download-the-acceptance-target)
- [Build the tool container images](#build-the-tool-container-images)
- [Sync third-party metadata](#sync-third-party-metadata)
- [Run a review](#run-a-review)
- [Model profiles: dev and prod](#model-profiles-dev-and-prod)
- [Prepare an end-to-end run](#prepare-an-end-to-end-run)
- [Run the Dagster deployment](#run-the-dagster-deployment)
- [Run the tests](#run-the-tests)
- [Working with other agent sessions](#working-with-other-agent-sessions)
- [Where things live](#where-things-live)

## What you need

For incremental offline lint, type, architecture and self-scan checks, see
[development quality gates](docs/development/quality-gates.md). The checked-in CI runs an
explicit bounded unit/contract allowlist, never integration, acceptance or live suites.

| Requirement | Why |
| --- | --- |
| Git | Clone this repository and the review target. |
| Python 3.12 | Matches the deployment/quality environment. Package metadata advertises >=3.11, but renderer syntax still has a [known minimum-version gap](docs/TODO.md#t-160-reconcile-the-advertised-python-minimum-with-renderer-syntax). |
| Docker Engine with the Compose v2 plugin, or Docker Desktop | Tool images, isolated builds, the cve-bin-tool database builder, and the Dagster stack. |
| Claude Code CLI (`claude`), signed in; or the opt-in Copilot SDK setup | Default model calls use `claude-cli`; `copilot-dev` and `copilot-prod` use a separate Copilot subscription login. An unavailable model blocks intake. |
| Disk space | Feed data, tool images and CodeQL databases are large; space depends on the selected inputs and coverage. |
| `NVD_API_KEY` (optional) | Uses the authenticated NVD rate during metadata sync. |

All runtime settings (models, timeouts, worker counts, schedules, feed sources) live in
[`appsec-review.toml`](appsec-review.toml). Change them there rather than in prompts or scripts.

Customer evidence uses strict assurance by default. Reduced repeated verification is an explicit
operator opt-in for approved first-party projects. Both modes exclude supplied platform
software/images/tools from customer scanning and payload fingerprinting; customer deliverables,
dependencies, generated outputs and build-chain evidence remain in scope. See
[performance and assurance](docs/operations/performance-assurance.md) for immutable policy,
declared releases, resource admission, required builder readiness and rollout limitations.

### Software inventory

The files in the last column declare these dependencies. Individual build/provider adapters can
require additional commissioned capabilities; the tables are not an exhaustive host-readiness proof.

**Required to run**

| Requirement | Needed for | Where declared |
| --- | --- | --- |
| Declared runtime dependencies installed in the checkout's environment; use Python 3.12 for this setup | The package and its CLI; the advertised >=3.11 minimum has the T-160 renderer limitation above | `pyproject.toml` (`requires-python`, `dependencies`) |
| Docker with `docker buildx` (`--load`, `--network none`) | Operator tool/build-environment provisioning and container execution; review-time derived images use the bounded builder below | `containers/build.py`, `src/appsec_review/container_runtime/` |
| Claude Code CLI `claude` on `PATH`, signed in | Model calls; `provider = "claude-cli"` | `appsec-review.toml`, `src/appsec_review/inference/claude_cli.py` |
| Tool images (below), provisioned locally | Image references selected by readiness and execution policy; a catalog declaration is not proof that its tool ran | `containers/catalog.toml` |

**Required to test (host virtual environment, `pip install -e ".[test]"`)**

| Requirement | Needed for | Where declared |
| --- | --- | --- |
| `pytest>=8`, `hypothesis==6.170.0`, `PyYAML==6.0.3` | The suite (`tests/review` uses Hypothesis; the SEI CERT rule-pack tests use PyYAML) | `pyproject.toml` (`test` extra) |
| `git` | Source-history, change-context, SAST-flow and nothing-to-find tests (skipped without it) | `tests/` (`shutil.which("git")`) |
| Target checkout `targets/appsec-multi-vuln` | Tests that read the acceptance target (skipped when absent) | `tests/conftest.py`; [Download the acceptance target](#download-the-acceptance-target) |

**Optional or opt-in**

| Requirement | Needed for | Where declared |
| --- | --- | --- |
| `dagster` extra (`dagster`, `dagster-postgres`, `dagster-webserver`, all pinned) | Dagster tests on the host; otherwise they are skipped. The deployment image installs its own pinned set | `pyproject.toml`, `deploy/dagster/requirements.txt` and `requirements.lock.txt` |
| `rulepacks` extra (`PyYAML==6.0.3`) | Validating or evaluating `rules/sei-cert/` without the full `test` extra | `pyproject.toml` |
| Docker Compose v2 plugin | The Dagster stack | `deploy/dagster/compose*.yaml` |
| Commissioned bounded-builder service, immutable local BuildKit image, Docker/Skopeo and verified native cgroup-v2 limits | Required dependency or CodeQL derived images when no eligible prepared image exists; package-network recipes also need isolated operator egress. Not provisioned or enabled by this repository change | `review_policy.image_builder`; [performance and assurance](docs/operations/performance-assurance.md#scheduling-and-limits) |
| Host `semgrep` or `opengrep` (or `APPSEC_REVIEW_SEMGREP` / `APPSEC_REVIEW_OPENGREP`) | Rule-pack engine tests (skipped without it; some use the pinned Semgrep image instead) | `src/appsec_review/rulepacks/sei_cert/engines.py`, `tests/test_semgrep_rules.py`, `tests/test_cpp_cert_rules.py` |
| `bash`, and `pwsh` | The launcher-parity test (skipped without both) | `tests/test_container_builds.py` |
| `java` and `APPSEC_GRADLE_HOME` | Gradle provenance test | `tests/test_gradle_provenance.py` |
| `APPSEC_LIVE_SEEDED_CLANG=1`, `clang++-18` for the compiler check, and the built `tool-native-cpp`, `tool-clang-static-analysis` and `tool-joern` images for the container check | `tests/live/test_seeded_clang_live.py` | that file |
| `APPSEC_RUN_LIVE_INFERENCE=1` and a signed-in `claude` | Live model recipe inference in `tests/test_live_build_toolchains.py` | that file |
| `APPSEC_REVIEW_SIGNING_INTEGRATION=1`, `/usr/bin/openssl`, a Docker daemon with buildx and the local `appsec-review/base-python:3.12-bookworm` image (never pulled) | Real-OpenSSL image and module signing tests: signed image launch through `ContainerExecutor`, module enforcement in a container built like the Dagster runtime stage, the isolated host bootstrap, `--all-pinned --builder-service-config`, the container self-check against real containers and (Windows only) NTFS key custody | `tests/integration/signing/` |
| `APPSEC_MULTI_VULN_WORKSPACE`, `APPSEC_CPP_ACCEPTANCE_TARGET`, `APPSEC_REVIEW_BUILDENV_PINS=local` | Live code-graph, C++ acceptance and build-image tests | `tests/live/test_code_graph_live.py`, `tests/orchestration/dagster/test_post_build_security.py`, `tests/integration/test_family_project_builds.py` |
| Built tool, build-environment and CodeQL images | Live, integration and full-tier tests (skipped, naming the missing image) | `containers/catalog.toml` |
| `NVD_API_KEY` | Authenticated NVD rate during metadata sync | `docs/operations/third-party-data-sync.md` |

**Tool images.** [`containers/catalog.toml`](containers/catalog.toml) owns the image declarations;
the [generated inventory](docs/generated/inventory.json) and
[tool-purpose matrix](docs/generated/matrix-tool-bucket.md) project them without a second
hand-maintained list here. [`containers/README.md`](containers/README.md) explains provisioning.
Each image's recipe and lock files own its input versions. Managed compiler readers come from
their declared images; host compiler requirements belong to the explicitly selected native or
live-test boundary.

**Native SBOMs use SPDX 2.3 JSON.** Dependency intelligence augments the source inventory with
bounded vendored/header-only discovery, without requiring CMake, Conan, or a successful build.
Exact source evidence, uncertain/conflicting versions, coverage gaps, provenance, and measured
publication outcomes remain visible. It reuses the Syft image; see
[`docs/operations/native-sbom.md`](docs/operations/native-sbom.md).

**Unity projects** retain engine identity alongside their C#/native language inventory. Bounded
project/package descriptors feed the source/build SPDX 2.3 inventory, deterministic planning, and
an opt-in, explicitly provisioned Unity executor. No Editor, license, mobile SDK, or Unity image is
installed automatically. Missing capability is a build-coverage gap, not missing source analysis;
see [Unity builds](docs/operations/unity-build.md).

**CodeQL** is not in the catalog. Its licensed payload (CLI, extractors, query packs) is not in this
repository: on any Linux Docker host (native Linux or WSL 2, not Windows PowerShell)
`containers/tools/codeql/build-source-image.sh` acquires the declared CodeQL bundle and
coding-standard packs, verifies their pinned hashes and builds the recipe's source/custom tags.
Observed execution image IDs and preinstalled runtime declarations belong to the host-owned
`deploy/dagster/host-pins.toml`; recipe and release declarations remain separate. Customer evidence
processing excludes supplied tooling bytes; deployment integrity verification is a separate boundary. See
[`containers/tools/codeql/README.md`](containers/tools/codeql/README.md),
[`LICENSE.md`](containers/tools/codeql/LICENSE.md) and
[`docs/operations/codeql-analysis.md`](docs/operations/codeql-analysis.md). Without it, CodeQL
scopes are recorded as coverage gaps.

Hash-pinned downloads for the images are fetched and checked by `containers/build.py` against each
`assets.lock.json`; `tool-native-cpp` and `tool-tree-sitter` need their inputs acquired first (see
[Build the tool container images](#build-the-tool-container-images)).

## Platform choice

| Platform | Direct CLI review | Tool image builds | Dagster deployment |
| --- | --- | --- | --- |
| Linux | Supported | Supported | Supported |
| Windows through WSL 2 | Supported | Supported | Supported (recommended on Windows) |
| Native Windows (PowerShell) | Supported | Supported | Supported with container Claude sign-in |

The default execution vertical is Linux x86-64. Individual build adapters can use separately
commissioned native or platform-specific capabilities; the table is not proof of every target
family's support. On a Windows machine, WSL 2 is the normal repository-development route.

For repository development and tests, use Linux or WSL with the checkout on the Linux filesystem
(for example, `~/src/appsec-review`, not `/mnt/c/...`). Windows-mounted checkouts can fail POSIX
path-custody checks even when Python runs inside WSL. Repository agents need explicit user
permission to work on native Windows; see [AGENTS.md](AGENTS.md).

### Line endings and hashes

[.gitattributes](.gitattributes) controls line endings independently of a user's `core.autocrlf`.
Portable text, including Bash and PowerShell, uses LF on both platforms. `.bat` and `.cmd` files
use CRLF in the working tree and canonical LF in Git. Git blob identities therefore agree across
platforms, although a raw working-tree SHA-256 changes when line endings change.

Rule packs, reference data, test fixtures and acceptance seeds are marked `-text`: Git checks out
their exact committed bytes, including any upstream CRLF or mixed endings, without conversion.
Their raw hashes and byte offsets must stay identical everywhere; do not normalize them before
verification or refresh a lock merely to hide conversion. [.editorconfig](.editorconfig) supplies
matching editor defaults without changing those byte-pinned inputs.

Attributes do not rewrite an existing checkout. If it already has converted files, preserve any
local edits and use a fresh clone on the Linux filesystem. Do not blindly run
`git add --renormalize .`: changes to byte-pinned content require an intentional source update and
the corresponding provenance/lock procedure.

## Setup on Linux

Install the prerequisites (shown for a Debian/Ubuntu release whose approved repositories provide
Python 3.12; provision that interpreter separately on older distributions):

```bash
sudo apt-get update
sudo apt-get install -y git python3.12 python3.12-venv
```

Install Docker Engine and the Compose plugin by following
<https://docs.docker.com/engine/install/>, then let your user talk to the daemon:

```bash
sudo usermod -aG docker "$USER"
newgrp docker
docker version
docker compose version
```

Install and sign in to the Claude Code CLI (see <https://code.claude.com/docs>), then confirm it is
on `PATH`:

```bash
claude --version
```

Clone the repository and create a virtual environment:

```bash
git clone https://github.com/wsollers/appsec-review.git
cd appsec-review
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

Give every checkout its own `.venv`. An editable install points at the checkout it was installed
from, so a test run that borrows another checkout's environment tests that checkout's code. Confirm
the import path before trusting a run:

```bash
python -c "import appsec_review; print(appsec_review.__file__)"   # must be inside this checkout
```

Install the optional Dagster extras only if you want to run the Dagster tests on the host:

```bash
python -m pip install -e ".[dagster]"
```

The `test` extra already includes PyYAML. Install the smaller `rulepacks` extra instead only to
validate or evaluate the SEI CERT rule pack under `rules/sei-cert/` without the rest of the test
dependencies (the SEI CERT rule-pack tests are skipped when PyYAML is missing):

```bash
python -m pip install -e ".[rulepacks]"
```

Confirm the CLI loads the central configuration:

```bash
appsec-review schedules
```

Continue with [Download the acceptance target](#download-the-acceptance-target).

## Setup on Windows through WSL 2

From an elevated PowerShell, install WSL 2 with Ubuntu and reboot if asked:

```powershell
wsl --install -d Ubuntu
```

Install Docker Desktop for Windows, then in **Settings → General** enable *Use the WSL 2 based
engine* and in **Settings → Resources → WSL integration** enable integration for your Ubuntu
distribution.

Docker Desktop and every WSL distribution share one WSL 2 virtual machine. Builds and CodeQL are
memory-heavy, so give that machine an explicit limit in `%UserProfile%\.wslconfig`:

```ini
[wsl2]
memory=16GB
swap=8GB

[experimental]
autoMemoryReclaim=dropCache
```

Apply the change (this stops all WSL distributions and running containers), then restart Docker
Desktop:

```powershell
wsl --shutdown
```

Open the Ubuntu shell. Keep the clone on the Linux filesystem (for example under `~`), not under
`/mnt/c/...`; bind mounts and file scans are far slower across the Windows boundary, and Linux file
ownership for `runs/` and `data/` only works on the Linux side.

```bash
sudo apt-get update
sudo apt-get install -y git python3.12 python3.12-venv
docker version
docker compose version
```

Install and sign in to the Claude Code CLI inside the WSL distribution (the Windows install is not
visible to Linux processes or to the Dagster containers):

```bash
claude --version
```

Install GitHub CLI 2.17 or later inside the WSL distribution and sign in with the account whose
access source-history GitHub enrichment should use. Whoever starts or restarts the stack,
`deploy/dagster/bin/lifecycle.py` passes that login's `gh auth token` into the code location as
`GITHUB_TOKEN` (see [source-history operations](docs/operations/source-history-analysis.md#github-identity-credentials-and-network-access)).
Ubuntu 22.04's packaged `gh` 2.4 lacks `gh auth token`, so install it from GitHub's repository,
following <https://github.com/cli/cli/blob/trunk/docs/install_linux.md> and checking the keyring's
published SHA256:

```bash
(
  set -euo pipefail
  out=$(mktemp)
  wget -nv -O "$out" https://cli.github.com/packages/githubcli-archive-keyring.gpg
  echo "6084d5d7bd8e288441e0e94fc6275570895da18e6751f70f057485dc2d1a811b  $out" | sha256sum -c -
  sudo mkdir -p -m 755 /etc/apt/keyrings /etc/apt/sources.list.d
  sudo install -m 644 "$out" /etc/apt/keyrings/githubcli-archive-keyring.gpg
  rm -f "$out"
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
    | sudo tee /etc/apt/sources.list.d/github-cli.list >/dev/null
  sudo apt update
  sudo apt install -y gh
)
hash -r
gh --version
gh auth status || gh auth login --hostname github.com
gh auth token --hostname github.com >/dev/null && echo "gh auth token works"
```

If GitHub rotates its signing key, the checksum check fails; take the new value from the install
page rather than skipping the check. Without a usable login, stack starts print why and runs record
`github_credentials_missing`.

Then follow the same clone and virtual-environment steps as Linux:

```bash
cd ~
git clone https://github.com/wsollers/appsec-review.git
cd appsec-review
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
appsec-review schedules
```

From here on, run every command in this README from the WSL shell using the Linux (bash) form.

On `WSOLLERS1`, connect from Windows PowerShell with the verified alias **`ssh wsl-ubuntu`**
(`ssh -p 2222 wsollers@127.0.0.1` is equivalent). The existing Linux checkout is
`~/projects/appsec-review`. Check connectivity and checkout identity without changing files:

```powershell
ssh wsl-ubuntu "cd ~/projects/appsec-review && git rev-parse --short HEAD"
```

Use the configured alias rather than guessing one from the Windows hostname. See the
[WSL SSH setup and verification guide](docs/operations/ssh.md) for other hosts; connecting does
not authorize editing a checkout frozen for an active review.

## Setup on native Windows

Install Git for Windows, Python 3.12 from <https://www.python.org/downloads/windows/> (tick *Add
python.exe to PATH*), and Docker Desktop (WSL 2 engine). Apply the `.wslconfig` memory limit shown
in the WSL section; Docker Desktop uses the same virtual machine.

The committed `.gitattributes` and `.editorconfig` control line endings; preserve byte-pinned
inputs rather than relying on a global `core.autocrlf` change. This operator setup option does not
grant repository agents permission to develop or test on native Windows.

Clone the repository and create a virtual environment in PowerShell:

```powershell
git clone https://github.com/wsollers/appsec-review.git
cd appsec-review
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
appsec-review schedules
```

If PowerShell refuses to run the activation script, allow local scripts for your user first:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Native Windows limitations:

- Native Windows Dagster uses a Linux Claude CLI installed inside its code-location image. Sign in
  once inside that container; its Claude home persists in a Docker volume. The Windows host Claude
  login is separate.
- The direct CLI and `containers/build-all.ps1` work from PowerShell, with Docker Desktop running
  the Linux containers.
- Windows-native target coverage and restricted-executor commissioning remain adapter-specific;
  a working PowerShell orchestrator does not prove them. See the
  [Windows host contract](docs/architecture/windows-host-runner.md) and T-042/T-049 in
  [`docs/TODO.md`](docs/TODO.md).

## Download the acceptance target

`targets/` holds local target checkouts. It is ignored by Git (everything except its own
`.gitignore`), so a target never enters this repository. The acceptance target is
[`wsollers/appsec-multi-vuln`](https://github.com/wsollers/appsec-multi-vuln), a deliberately
vulnerable multi-language repository. Several tests and the Dagster deployment default expect it at
`targets/appsec-multi-vuln`.

Linux or WSL:

```bash
git clone https://github.com/wsollers/appsec-multi-vuln.git targets/appsec-multi-vuln
```

Native Windows:

```powershell
git clone https://github.com/wsollers/appsec-multi-vuln.git targets\appsec-multi-vuln
```

Reviews run against the target commit pinned in
[`docs/reviews/native-evaluator-guide.lock.json`](docs/reviews/native-evaluator-guide.lock.json),
which also pins the evaluator guide commit. Check it out before a review, and move the target only
between runs, never while a run or test suite reads it:

```bash
git -C targets/appsec-multi-vuln checkout 29943842cc0c6a8ed5171417b0bccf5c6769f4ef
```

That pinned fixture is intended for blind evaluation; `tests/test_blind_target_isolation.py`
checks its isolation when available. This is not an automatic guarantee for another checkout:
generic catalog exclusions do not detect answer keys. In particular, a target listing that
contains `PLANTED.md` needs an explicit frozen exclusion and verified worker-input boundary
before its review can be called blind ([T-5269](docs/TODO.md)).
Do **not** clone the evaluator guide (`appsec-multi-vuln-guide`)
under `targets/` or anywhere a review can see it. It holds the answer key and a per-defect inventory
(`data/defect-inventory.json`, validated with its `scripts/defect_inventory.py`). If you need it for
evaluation, keep it outside this repository and point `APPSEC_EVALUATOR_GUIDE` at it.

Any other target works the same way: clone it beneath `targets/` and pass its path with `--target`
(direct CLI) or `APPSEC_REVIEW_TARGET` (Dagster).

To review a pinned **system** instead, configure it under `[[target_acquisition.systems]]`. A
system has one or more components, because one reviewed system may span several source-control
systems. Each component is a Git commit (the default kind) with its submodules checked out
recursively, a submitted Perforce changelist, or a GitLab, Gerrit, or Azure DevOps review revision.
Then run:

```bash
appsec-review start --system storefront
```

The `job_target_acquisition` gate acquires every component in parallel into
`targets/<system>/<component>/` before intake, and discovery then runs once over the composed
`targets/<system>/` root. `appsec-review acquire-target --system <id>` does the same outside a run.
Acquisition writes hash-pinned manifests, records failed components as named gaps, and never
touches an existing checkout. Source history automatically processes eligible acquired components
at their pinned revisions and maps evidence to the composed root; acquired review records feed
change-context without separate per-repository wiring. Unsupported or unavailable history remains
a named gap, and live enrichment still requires the configured credentials and endpoint policy. See
[`docs/operations/target-acquisition.md`](docs/operations/target-acquisition.md).

## Build the tool container images

[`containers/catalog.toml`](containers/catalog.toml) is the inventory of every image: tool images,
shared runtime bases, and the language build environments under `containers/buildenv/` (built on a
shared native toolchain image). The Bash and PowerShell launchers call the same engine,
[`containers/build.py`](containers/build.py). Downloads are checked against `assets.lock.json`
before each build, and Docker build steps run without network access. Results go to
`runs/container-builds/<run-id>/`. See [`containers/README.md`](containers/README.md) for details.

Image-specific acquisition helpers and required local assets are documented in
[container operations](containers/README.md) and each image's README. Acquisition can require
network access even when the subsequent Docker build is networkless. Use those declarations
rather than assuming every image has the same pre-build procedure.

Linux or WSL:

```bash
containers/build-all.sh --list
containers/build-all.sh --validate-only
containers/build-all.sh build --all --jobs 4 --continue-on-error
containers/build-all.sh smoke --all
```

Native Windows:

```powershell
containers/build-all.ps1 --list
containers/build-all.ps1 --validate-only
containers/build-all.ps1 build --all --jobs 4 --continue-on-error
containers/build-all.ps1 smoke --all
```

To build only a few images:

```bash
containers/build-all.sh build tool-gitleaks tool-semgrep tool-infer
```

The CodeQL images use the Linux-host command `containers/tools/codeql/build-source-image.sh`,
which acquires hash-verified payloads and builds the recipe's declared tags.
No proprietary CodeQL payload is committed; see
[`containers/tools/codeql/LICENSE.md`](containers/tools/codeql/LICENSE.md) and
[`docs/operations/codeql-analysis.md`](docs/operations/codeql-analysis.md). Without it, CodeQL scopes
are recorded as coverage gaps.

Images move forward; a rebuild is not a byte-for-byte reproduction guarantee. An intentional
recipe or payload update requires its acquisition/lock verification and an authorized build/smoke.
Do not refresh a hash merely to accept unexpected download or newline drift. The image owner
records observed IDs in ignored host bindings, never in the tracked recipe/catalog. Bindings
belong to the selected daemon and are not copied from another host. See
[Moving forward, not reproducing](containers/README.md#moving-forward-not-reproducing).

The operator provisions catalog/tooling images with `containers/build.py`, updates local bindings
with `appsec-review update-image-pins --write`, and uses the configured signing procedure.
Some review build paths can request bounded derived images from an explicitly commissioned builder;
this is not unrestricted image construction by a worker. Every review then verifies at its
start (`job_image_pin_verification`) that every enabled catalog image, build profile and CodeQL source
image resolves on the local daemon to exactly its pin, and fails before intake naming every missing
image or moved tag. See
[`docs/operations/image-pin-verification.md`](docs/operations/image-pin-verification.md). With the
opt-in `[signing] image_enforcement = "required"` (the default is `"disabled"`), every launch or
reuse of a pinned image then verifies its signature and refuses an unsigned or untrusted image ID;
see [`docs/operations/signing.md`](docs/operations/signing.md).

## Sync third-party metadata

Vulnerability and threat-reference data is fetched by `job_third_party_data_sync`. Its
[canonical job contract](docs/operations/job_third_party_data_sync.md) lists the configured feed
branches and their publication boundaries, including scanner database synchronization. This
standalone maintenance job is not an unconditional node of every review.

Each publication is an immutable, hash-manifested snapshot, and `current.json` moves only after
validation. A failed refresh keeps the previous last-known-good snapshot. Host-level status
pointers are written to `runs/metadata/`. Feed data and run receipts are local state and are never
committed. Full details are in
[`docs/operations/third-party-data-sync.md`](docs/operations/third-party-data-sync.md).

New configurations bound each expanded NVD file and each cve-builder layer to **512 MiB**.
The cve-builder cumulative ceiling is **4 GiB**, independently for compressed staging and
expanded replay; it is not an unlimited-feed guarantee. Frozen configurations retain their
original limits. The baked builder reader still has a separately authorized rollout gap
([T-5263](docs/TODO.md)); no real-feed replay is implied by offline accounting tests.

Run the sync once before your first review, and again whenever you want fresher data. Docker must be
running.

Linux or WSL:

```bash
export NVD_API_KEY=<your-nvd-api-key>   # optional
appsec-review run job_third_party_data_sync --trigger manual
```

Native Windows:

```powershell
$env:NVD_API_KEY = "<your-nvd-api-key>"   # optional
appsec-review run job_third_party_data_sync --trigger manual
```

The first NVD bootstrap downloads every yearly feed and takes a while. Without `NVD_API_KEY` the
configured unauthenticated delay applies. A nonzero exit means at least one branch failed; check
the unit receipts under
`runs/<run-id>/data/jobs/job_third_party_data_sync/attempts/<attempt-id>/` rather than assuming
the data is current.

When the Dagster stack is running, the same job runs nightly at `00:00 UTC` (configured under
`jobs.job_third_party_data_sync.schedule` in `appsec-review.toml`). To launch it by hand there, see
[Run the Dagster deployment](#run-the-dagster-deployment).

### Grype database and optional scanning

Grype is disabled by default (`[tools].disable_grype = true`), and its unit is recorded as a
`CONFIGURED_DISABLED` gap. The independent `grype_db_sync` branch of the nightly metadata job
nevertheless prepares the database: bounded verified-HTTPS download, supported offline import and
validation using preinstalled `tool-grype`, and immutable publication under `data/feeds/grype`.
This replaces the manual snapshot publisher. Missing provenance, stale builds or failed validation
leave the last-known-good pointer unchanged.

To opt into scanning, set `disable_grype = false` only after provisioning the pinned image and a
validated, fresh `grype-snapshot/2` cache. Scanners remain networkless and require the same
validator image/release. The new `zstandard` runtime dependency requires an authorized Dagster
image rebuild before deployment; adding the step is not evidence that nightly execution is active.
See [Grype database synchronization](docs/operations/third-party-data-sync.md#grype-database-cache).

### cve-bin-tool binary version matching

`[tools].enable_cve_bin_tool = true` lets `job_artifact_security_analysis` run the catalog image
`tool-cve-bin-tool` (cve-bin-tool 3.4) over each accepted produced binary, offline, against the
verified database snapshot the nightly `cve_bin_tool_db_build` branch publishes under
`data/feeds/cve-bin-tool`. A match is a lead about a vendored or linked library version joined to
the pinned advisory feeds, never a confirmed vulnerability, and a missing or unverifiable snapshot
is a named gap. See [produced-artifact security
analysis](docs/operations/artifact-security-analysis.md#cve-bin-tool-version-strings-in-produced-binaries).

## Run a review

For a full Dagster review, start with the
[review startup guide: required inputs, features and flags](docs/operations/review-startup.md).
It includes PowerShell/WSL and Linux launch sequences, all `review-start` options, and the
TOML-only feature gates. The direct CLI and Dagster use the same enabled semantic graph from
[`orchestration.topology`](src/appsec_review/orchestration/topology.py), projected from typed
job input and scheduling contracts. The CLI executes a deterministic topological order; Dagster
can schedule independent branches concurrently. The [generated inventory](docs/generated/inventory.json)
and [canonical job pages](docs/operations/README.md) describe declarations, not observed run coverage.
Standalone maintenance and internal build transactions are not unconditional graph nodes.

Enabled completion producers run before one certified gate. The direct driver
dispatches post-gate export and report sequentially, but they are independent graph peers:
the report consumes only the gate snapshot, never OpenVEX output.

Start a review from the repository root with the virtual environment active:

```bash
appsec-review start --target targets/appsec-multi-vuln
```

Or name a configured system; `target_acquisition` acquires or re-verifies its components before
intake and the rest of the graph reviews the composed `targets/<system>/` root:

```bash
appsec-review start --system storefront
```

The command prints a JSON summary that includes the `run_id` (for example `2026-10-08-0001`). Use
it to inspect or resume the run:

`start --compiler-target clang|msvc` selects the native debug-symbol lane for that run
(default `clang`); `--target` still names the checkout. The compiler selection is frozen with
the configuration and restored on resume. This selects DWARF versus native PDB analysis, not a
Windows build environment. Symbol extraction automatically reuses the accepted build image;
managed compiler images include both LLVM readers, with the pinned native analysis image
covering prebuilt artifacts and older/incompatible build environments. No host LLVM paths
are required. See the [debug-symbol design](docs/architecture/debug-symbol-indexing.md).

```bash
appsec-review logs --run-id <run-id>
appsec-review logs --run-id <run-id> --follow
appsec-review logs --run-id <run-id> --job job_target_catalog --level ERROR --raw
appsec-review plan-tools --run-id <run-id>
appsec-review metrics --run-id <run-id>
```

Explain and then perform a resume (pass `--system <id>` instead of `--target` for a system run).
`plan-resume` is read-only:

```bash
appsec-review plan-resume --run-id <run-id> --target targets/appsec-multi-vuln
appsec-review resume --run-id <run-id> --target targets/appsec-multi-vuln
appsec-review resume --run-id <run-id> --target targets/appsec-multi-vuln --force-from job_target_catalog
```

An implementation change requires [explicit repair admission](docs/operations/recovery-repair.md),
not just `--force-from`. Launch-time dependency manifests (`implementation-release.json`) identify
each job's imported module, validator and script closure; release labels alone cannot admit reuse.
`plan-repair`, `failure-replay`, and `select-job-tests` explain recovery without executing work.
Unchanged descendants of a repaired job revalidate against upstream content equivalence at dispatch
(`REVALIDATE`); every enabled graph job, including post-index consumers, can be forced with
`--force-from`, which invalidates its actual dependents.

Other options: the global `--config <path-or-file-URI>` (before the subcommand) selects a
configuration other than `appsec-review.toml`; `logs` also filters by `--step`, `--task`, and
`--attempt`; `plan-resume` accepts the same `--force-from <job-id>` as `resume`; and
`appsec-review run <job-id> [--run-id <run-id>] [--trigger manual|schedule]` dispatches one job,
optionally into an existing run. Four further subcommands run outside a review graph:
`appsec-review acquire-target [--system <id>] [--verify-only]` (hash-pinned Git, Perforce or
review-export acquisition into `targets/`; see
[`docs/operations/target-acquisition.md`](docs/operations/target-acquisition.md)),
`appsec-review binary-decompile` (pre-run Ghidra decompilation; see
[`docs/operations/binary-decompilation.md`](docs/operations/binary-decompilation.md)),
`appsec-review update-image-pins [--write]` (re-pins every configured image-ID pin to the image its
tag resolves to on the local daemon after a host rebuild; see
[`docs/operations/image-pin-verification.md`](docs/operations/image-pin-verification.md)) and the
`appsec-review signing` group: `keygen` (an Ed25519 operator key, by default
`~/.config/appsec-review/signing/private/operator.pem`, optionally installing its public key as a
`<key id>.pem` trust anchor), `export-trust-anchor --into DIR` (an existing key's public anchor, for
the committed `deploy/dagster/trusted-keys/`), `install-trust-anchors [--source DIR]` (committed anchors
into the host trust directory, name/key-ID checked, never replacing a differing file),
`sign-image REFERENCE... | --all-pinned [--builder-service-config FILE]`
(signs local image IDs; `--all-pinned` signs only pinned images whose local ID equals the pin, plus
the named bounded builder service configuration's pins), `verify-image`,
`sign-modules`/`verify-modules` (signed `appsec_review` package manifests) and `export-bootstrap DIR`
(copies the standalone module-verification bootstrap). Each prints JSON, never private key material,
and exits nonzero on any failure; `[signing]` in `appsec-review.toml` supplies the OpenSSL binary,
trust anchors and image-signature directory unless overridden on the command line. Threat model, key
custody, enforcement points, runbook and named gaps:
[`docs/operations/signing.md`](docs/operations/signing.md).

Without installing the package, run the module from the source tree instead:

```bash
PYTHONPATH=src python -m appsec_review start --target targets/appsec-multi-vuln
```

```powershell
$env:PYTHONPATH = "src"
python -m appsec_review start --target targets/appsec-multi-vuln
```

CI configuration analysis and post-build security assessment are included on both execution
surfaces when enabled. The direct order is an execution order, not a claim that every adjacent
job consumes its predecessor. Typed contracts govern actual consumption; standalone maintenance
and internal transactions retain their separate dispatch boundaries.

The [OWASP assessment](docs/architecture/owasp-control-workbench.md) is enabled by default
with `mode = "assessment"` in all shipped profiles. Set
`jobs.job_owasp_control_assessment.settings.enabled = false` to opt out before freezing a run.
In both direct and Dagster graphs the enabled chain is accepted source/component/
build/static information → prioritization/code graph → security tagging/tag cloud → OWASP →
review data indexing (`control_evidence`) → package assembly → hunt and red/blue/independent
verification. Tags and classifications route work, never prove controls. Full pinned catalogs
contain 345 ASVS controls, 24 MASVS controls, 292 MASTG supporting tests and two 10-record risk
catalogs; narrow Python and C/C++ static procedures cover selected subjects, not full compliance
coverage. Configured assessment calls a worker and a fresh blinded reviewer. Qualification is an
explicit synthetic mode, not selected by input-file presence and never production-eligible.
Downstream OWASP interpretations remain provisional and indirect for every final predicate:
review roles must retrieve original evidence. See [settings, outputs and limits](docs/operations/owasp-control-assessment.md).
Direct `start`, `resume` and `plan-resume` select tagging and OWASP in this order when enabled.
`--force-from` can name either job in `resume`/`plan-resume`, but cannot bypass a disabled-job gate.
Third-party metadata sync remains standalone rather than becoming a required review predecessor.

`sanitizer_build` rebuilds the accepted native units with AddressSanitizer and UBSan in its own
workspace and never runs a produced binary; see
[`docs/operations/sanitizer-build.md`](docs/operations/sanitizer-build.md).
`final_publication_gate` and `final_report_publication` call no model: the gate certifies the accepted
review and pre-gate completion evidence, and the report reads only that certified gate snapshot to
write `final-report.json` and a deterministic `final-report.md`; see
[`docs/operations/final-report.md`](docs/operations/final-report.md).
Enabled PoC generation, remediation planning/validation and dossier publication run **before**
the single final gate by default for new reviews. PoC generation performs nonexecuting policy/
syntax validation; project compile replay is optional and defaults off. Remediation validation
distinguishes lexical, AST and compiler assurance instead of claiming every language was compiled.
Produced functions are never run, and checks establish neither runtime reproduction nor a verified
fix. New-run defaults do not change frozen historical configurations; manual
disabled PoC output requires explicit gate admission. See
[`docs/operations/poc-generation.md`](docs/operations/poc-generation.md),
[remediation](docs/operations/remediation.md) and [dossiers](docs/operations/dossier-publication.md).

`job_openvex_export` produces deterministic, model-free
OpenVEX `affected` statements only for the accepted gate's publishable confirmed findings,
with a protected evidence/limitations companion. It is **enabled by default**, with no setup:
author kind `tool`, author `AppSec Review`, conservative review/remediation/validation advice,
and an automatic `urn:appsec-review:source:<accepted_source_snapshot_sha256>` repository namespace.
Explicit pre-run author/action/IRI overrides are strict; `enabled = false` opts out, and frozen
historical disabled runs remain disabled, including refusal of manual redispatch.
Products identify the reviewed source snapshot and full
configuration, not a released binary or version range; local export does not authorize public
disclosure. Empty exports retain explicit non-clean accounting without writing an invalid empty
OpenVEX document. The user-selected boundary is **standalone post-gate export with gate-only reporting**:
OpenVEX is not a report field, attachment or prerequisite. At source
`74d93127`, checked-in and typed defaults automatically generate/verify protected files without
models, external publication or signatures. Exact focused verification and policy-change landing
are tracked in the [implementation record](docs/reviews/openvex-export-implementation.md);
this is not a claim of real accepted whole-chain, integration, acceptance or live Dagster validation.
See the [design](docs/architecture/openvex-export.md) and
[operator guide and diagrams](docs/operations/openvex-export.md).

See [`docs/operations/wave1-review.md`](docs/operations/wave1-review.md).

## Model profiles: dev and prod

**Selection:** set `APPSEC_REVIEW_PROFILE=prod`, or use `--profile prod` on the stack and review
scripts (`-Profile prod` in PowerShell). The default is `dev`; Copilot profiles opt into a
separate subscription login. Other values are errors. The
stack's profile is the container default; `review-start --profile` picks another profile of the same
provider family (Claude or Copilot) for one run, and a family switch needs a stack restart.

| Profile | Authoritative settings | Purpose |
| --- | --- | --- |
| `dev` (default) | [Central configuration](appsec-review.toml) | Development sizing; not a production test environment |
| `prod` | [Production profile](profiles/prod.toml) | Explicit production model, reasoning and budget selections |
| `copilot-dev` | [Copilot development profile](profiles/copilot-dev.toml) | Existing bindings with 4× aggregate dev AI budgets; inherited Claude planner/verifier remain |
| `copilot-dev-astra-6.2` | [Copilot Astra comparison](profiles/copilot-dev-astra-6.2.toml) | Every model slot uses `gpt-6.2-astra` / `high`, with 4× aggregate dev AI budgets |
| `copilot-dev-gemini` | [Copilot Gemini comparison](profiles/copilot-dev-gemini.toml) | Every model slot uses `gemini-4-carbon` / `high`, with 4× aggregate dev AI budgets |
| `copilot-dev-opus-5.5` | [Copilot Opus 5.5 comparison](profiles/copilot-dev-opus-5.5.toml) | Every model slot uses `claude-opus-5.5` / `high`, with 4× aggregate dev AI budgets |
| `copilot-prod` | [Copilot production profile](profiles/copilot-prod.toml) | Opt-in production selections through the Copilot provider |
| `copilot-carbon-prod` | [Copilot Gemini 4 Carbon production profile](profiles/copilot-carbon-prod.toml) | Opt-in production selections targeting `gemini-4-carbon` (`high` reasoning) across all model-calling jobs |
| `copilot-prod-astra-6.2` | [Copilot GPT 6.2 Astra production profile](profiles/copilot-prod-astra-6.2.toml) | Opt-in production selections targeting `gpt-6.2-astra` (`high` reasoning) across all model-calling jobs |
| `copilot-prod-opus-5.5` | [Copilot Claude Opus 5.5 production profile](profiles/copilot-prod-opus-5.5.toml) | Opt-in production selections targeting `claude-opus-5.5` (`high` reasoning) across all model-calling jobs |

For Copilot installation, separate-account login, catalog verification and deployment commands, see
[Copilot with a separate GitHub identity](docs/operations/model-profiles.md#copilot-with-a-separate-github-identity).
The existing `dev` and `prod` profiles use Claude. All three uniform comparison profiles and
`copilot-carbon-prod`, `copilot-prod-astra-6.2` and `copilot-prod-opus-5.5` override the active
planner bindings too; the two older Copilot profiles still inherit Claude planner/verifier
bindings ([T-5270](docs/TODO.md)), which the all-Copilot catalog guard refuses. Inspect resolved
configuration rather than inferring every task's provider from a profile's name. Uniform-model
comparisons retain pending-distinct-verification warnings; the approved development budget increase
does not change the 8h deadline, per-call limits, host resources, role assignments or assurance.

```bash
scripts/stack-restart.sh --profile prod
scripts/review-start.sh --profile prod --target appsec-multi-vuln
APPSEC_REVIEW_PROFILE=prod appsec-review start --target targets/appsec-multi-vuln
```

```powershell
scripts/stack-restart.ps1 -Profile prod
scripts/review-start.ps1 -Profile prod -Target appsec-multi-vuln
$env:APPSEC_REVIEW_PROFILE = "prod"; appsec-review start --target targets/appsec-multi-vuln
```

The exact prod values, the allowlist, the effect on fingerprints and the model contract, and what to
do when a work account names a model differently are in
[`docs/operations/model-profiles.md`](docs/operations/model-profiles.md).

## Prepare an end-to-end run

A review host can prepare a new end-to-end review in this order. This is a manual operator
sequence, not authorization for an agent to build images or run integration/acceptance checks
while repairing code. Record the commit of every result (`git
rev-parse HEAD` in this repository and in the target), and do not pull, reinstall or switch branches
in a checkout while a run or test suite uses it.

1. Update the checkout through its serialized integration owner. Refresh its own `.venv` only
   for dependency changes or missing dependencies; confirm the import path as shown above.
2. Check out the target at the commit pinned in the evaluator lock
   ([Download the acceptance target](#download-the-acceptance-target)).
3. Verify the required provisioned image identities. When a tooling/payload change requires an
   explicitly authorized build and smoke, follow
   [image provisioning](#build-the-tool-container-images). Record new host bindings and apply
   the configured signing procedure
   ([`docs/operations/signing.md`](docs/operations/signing.md#operator-runbook)).
4. Refresh selected third-party metadata when its configured freshness policy requires it
   ([Sync third-party metadata](#sync-third-party-metadata)).
5. If explicitly selected for this validation, run the nothing-to-find review on the pinned images
   ([End-to-end review of a target with nothing to find](#end-to-end-review-of-a-target-with-nothing-to-find)).
   Attribute any unexpected observation or job failure against the fixture and source.
   This integration check is not an implicit gate for every repair or merge.
6. Start the review ([Run a review](#run-a-review) or the Dagster `wave1_review` job) and leave the
   checkout and target alone until it finishes.

## Run the Dagster deployment

Use `~/projects/appsec-review` for WSL and a native drive checkout for Windows. Each has its own
Compose project, image, database, run data, targets, and Claude authentication. Stop the running
stack before switching hosts; the lifecycle script rejects a second active appsec stack.

On Linux or WSL 2, make sure `claude` is installed and signed in **before** bootstrap;
the Linux Compose overlay requires the Claude paths, and bootstrap records its binary, `~/.claude`, and
`~/.claude.json` paths in the ignored `deploy/dagster/.env`, together with your uid/gid so
containers do not leave root-owned files in `runs/` and `data/`. Running bootstrap again preserves
the existing secret and refreshes the host-specific keys.

```bash
python deploy/dagster/bin/bootstrap.py
python deploy/dagster/bin/lifecycle.py build
python deploy/dagster/bin/lifecycle.py start
python deploy/dagster/bin/lifecycle.py status
python deploy/dagster/bin/verify.py
```

The image is **tooling only** (interpreter, pinned dependencies, Docker client, provider CLIs,
signing verifier); your checkout is bind-mounted read-only into the stack at `/opt/app`, so the
Python you edit is the Python that runs. `lifecycle.py build` builds that image and signs and
verifies its ID with the operator key; you need it once, and again only when `requirements*.txt`,
a provider CLI pin or the signing verifier changes. `start` and `reload` verify the image, record
its ID in `deploy/dagster/.env`, sign the mounted `appsec_review` sources for that launch and launch
exactly that image, or refuse with exit code 3. After editing code, `lifecycle.py reload` is the
whole deployment step (seconds); the code location measures the new source identity at start, so
resuming a run that saw the old code goes through `plan-repair` and `admit-repair` as described in
[Recovery and repair](docs/operations/recovery-repair.md). While iterating on a development host
you may set `APPSEC_UNSIGNED_MODULES=1` in `deploy/dagster/.env` to skip per-launch module signing
(the image is still verified; a warning is printed). Create the key and trust anchor first; see
[Signed image](deploy/dagster/README.md#signed-image) and
[Deployment image and source mount](docs/architecture/deployment-image-and-source-mount.md).
The mounted checkout must be on WSL ext4 or native Linux, never under `/mnt/c` or `/mnt/f`.
The one-time preparation of a host — daemon context, key and committed anchor, image build, pin and
sign, CodeQL cache, stack, gate run — is [Run readiness](docs/operations/run-readiness.md); after it,
the routine source-only repair loop reloads rather than rebuilding an unchanged tooling image.

On native Windows, run the same commands in PowerShell, then sign in to the container CLI with
`docker compose --env-file deploy/dagster/.env -f deploy/dagster/compose.yaml -f deploy/dagster/compose.windows.yaml exec code-location claude auth login`.
The [serial smoke runner](deploy/dagster/README.md#serial-smoke-tests) verifies this login without
printing its credentials.

The console is at <http://localhost:3000> (bound to `127.0.0.1` only). `targets/` is mounted
writable for acquisition; build-workspace custody is a separate boundary described in
[acquisition and build](docs/architecture/target-acquisition-and-build.md),
and the default review target is `/opt/app/targets/appsec-multi-vuln`. To review a
different checkout under `targets/`, set `APPSEC_REVIEW_TARGET` in `deploy/dagster/.env` to its
container path, for example:

```bash
APPSEC_REVIEW_TARGET=/opt/app/targets/<your-target>
```

Sync metadata through Dagster:

```bash
python deploy/dagster/bin/smoke.py --platform linux --mode feeds
```

Use `--platform wsl` from WSL or `--platform windows` from native PowerShell. The smoke runner
checks for active runs and executes one live sync at a time.

Launch the full review graph through the guarded operator script. It prints a Dagster UUID and an
application run id; replace `DAGSTER_UUID` below with the printed UUID. See the
[startup feature and flag reference](docs/operations/review-startup.md) to choose the target,
profile, capacity overlay or first-error policy.

```bash
scripts/review-start.sh
scripts/review-watch.sh --run DAGSTER_UUID
python deploy/dagster/bin/verify.py --run-id DAGSTER_UUID --evidence runs/metadata/dagster-verification/DAGSTER_UUID.json
```

After an application-code-only change, use the measured-source reload path, without rebuilding
the tooling image. Deployment verification remains a separately authorized operator action:

```bash
python deploy/dagster/bin/lifecycle.py reload
python deploy/dagster/bin/verify.py
```

Diagnose and stop:

```bash
python deploy/dagster/bin/lifecycle.py logs
python deploy/dagster/bin/run_report.py --stale-seconds 3600
python deploy/dagster/bin/lifecycle.py stop
```

`stop` keeps all state. Do not run `docker compose ... down --volumes` in normal operation; that
deletes the Dagster and PostgreSQL volumes. The full operator guide, including run recovery, is
[`deploy/dagster/README.md`](deploy/dagster/README.md).

## Run the tests

Install the host test dependencies first (`python -m pip install -e ".[test]"`; add `.[dagster]`
for the Dagster tests). Pytest keeps its temporary and cache state under `test/tmp/` (configured in
`pyproject.toml`). Tests that need the acceptance target expect `targets/appsec-multi-vuln`, the
Dagster tests are skipped when the `dagster` extra is not installed, and live or image-dependent
tests are skipped, naming what is missing, until the opt-in requirements in the
[Software inventory](#software-inventory) are met.

Implicit collection excludes `tests/integration`, `tests/acceptance`, `tests/live` and root
`tests/test_live_*.py`; it still includes legacy paths not yet certified as code-level units.
The environment guard rejects production bindings when invoked. Xdist runs its controller
preflight, while explicit serial selection can omit the guard module. Each unit must be
independent and under ten seconds, but current path-budget and interception limits are detailed
in the [enforcement table](docs/architecture/testing.md#forward-contract-and-enforcement).
Timing records and named skips are evidence about the check, not proof of complete coverage.

Use a named base directory beneath `test/tmp/` for every session, and a bounded worker count:

```bash
python -m pytest -q -n 8 --shuffle-seed=1234 tests/unit/job_debug_symbol_indexing/test_contract.py \
  --basetemp=test/tmp/debug-symbol-contract
```

Long or multi-file selections use `scripts/run-tests.sh`, not an unbounded whole-suite command.
Integration, acceptance and live checks require explicit user authorization even when their
paths can be selected. Standards, tiers and the working loop are in
[`docs/architecture/testing.md`](docs/architecture/testing.md).

### Bounded integration acceptance

The public acceptance driver selects exact producer/consumer obligations from
[`tests/acceptance_inventory.json`](tests/acceptance_inventory.json), runs real application
jobs with declared scripted external boundaries, and requires complete collection, passing
cases and confirmed owned-process cleanup. It is always strict: skips and known failures do
not establish acceptance.

```powershell
.\scripts\run-tests.ps1 -Acceptance quick -Workers 1 -DryRun
.\scripts\run-tests.ps1 -Acceptance signals -Workers 1
```

```bash
scripts/run-tests.sh --acceptance quick --workers 1 --dry-run
scripts/run-tests.sh --acceptance signals --workers 1
```

Use the checkout's own virtual environment; process selections also need the Dagster host
dependencies. Serial is the default, with at most two workers. All state, fixture runs and
production-format telemetry stay beneath a unique `test/tmp/acceptance/` root, never production
`runs/`, `data/` or `targets/`. This supports process/storage isolation beside a review, not
zero shared CPU/I/O contention. Review uses dependency-ready producers, strict OUTPUT-only
post-cleanup detachment and invocation-specific seals before fresh private readers.
The approved bounded exhaustive series is **qualified at `856300ca`**, including main
`a31d4249`: integrity 12/12, outcomes 10/10 and review 13/13, sequentially with two workers
and distinct fresh invocations. Its 35 executions / 31 unique cases took **1138.249 seconds
(18 minutes 58.249 seconds)** wrapper wall time, within every member's 600-second cap and
all individual 60/120-second caps, with owned cleanup zero and no production services touched.
This is not a monolithic `review-exhaustive` pass; that 31-case selection stays unqualified.

`quick` targets under ten minutes with a twelve-minute hard cap. At historical frozen source
`a4ce5459`, all three two-worker quick warm runs
passed 38/38 in 559.626, 551.899 and 567.917 seconds, genuinely demonstrating the runtime goal
of under ten minutes for two workers, not the serial default.
The named portable process profile passed 13/13 in 351.471 seconds with one worker at that
same historical source; no new warm/portable or platform/provider proof is claimed at
`856300ca`. Prior monolithic and `086ded0a` integrity failures remain recorded.
Optional real-tool, deployed,
provider, guidance, warm-CodeQL and native profiles currently fail as unimplemented rather
than silently passing.

See the [acceptance operator guide](docs/operations/bounded-acceptance.md) for exact profiles,
deadlines, prerequisites, result artifacts and limitations; the
[architecture](docs/architecture/bounded-acceptance.md) for authentic joins and final-report
authority; and the [implementation record](docs/reviews/integration-live-test-implementation.md)
for revision-specific results. These commands do not run the broader live/deployed acceptance
tools described below or authorize external services.

### End-to-end review of a target with nothing to find

`tests/integration/test_nothing_review.py` runs the review graph that `appsec-review start` runs
(the CLI graph filtered by each job's `settings.enabled`) through `GraphRunner` against a benign
repository it creates under its base directory: `README.md`, `greeter.py`, `src/add.c` and a
`CMakeLists.txt`, committed with a fixed author and date. No live model is called: a replay
transport stands in for the configured providers, reports every configured model available and
answers the planning request with the CMake recipe. The test's configuration copy disables
`job_image_pin_verification`; every other job is the registered job. Both tiers assert that every enabled
job has an accepted handoff (or, in the first tier, a named reason it could not run), that missing
coverage is a named gap and makes its job `COMPLETED_WITH_GAPS` rather than `SUCCEEDED`, that every
evidence tool has a disposition with a reason when it did not run, that the accepted index holds no
security observation, that the run-bound configuration, the hash-pinned guidance bundles and every
handoff artifact verify, and that the dataset publication audit has no violation.

- **No-Docker tier** (runs anywhere, about a minute). A `docker` stub that reports an unreachable
  daemon is first on `PATH`, so the tier behaves the same on a host with images. A job that needs a
  container image (or only the handoff of such a job) is recorded with the image it named, removed,
  and the same run is resumed.

  ```bash
  python -m pytest -p no:cacheprovider tests/integration/test_nothing_review.py \
    -k without_container_images --basetemp=test/tmp/nothing-review
  ```

- **Full tier** (any Linux or WSL 2 Docker host with the pinned images built from this repository). It uses the real Docker
  daemon, runs the whole graph in one pass, requires every job to finish, and asserts that every
  scanner that ran observed nothing. It skips, naming what is missing, when the daemon, an enabled
  catalog tool image or a build-profile image is unavailable.

  ```bash
  python -m pytest -p no:cacheprovider tests/integration/test_nothing_review.py \
    -k with_pinned_images --basetemp=test/tmp/nothing-review-full -rs
  ```

A security observation on this target is a false positive in the rule that raised it; report the
rule rather than changing the target.

Run long suites in a dedicated worktree with its own `.venv`
(`git worktree add ../appsec-review-<name> <commit>`) rather than in a checkout another session or
a review uses.

Run the deployment test suite in its pinned image:

```bash
docker build --file deploy/dagster/Dockerfile --target test --tag appsec-review-dagster-test .
docker run --rm appsec-review-dagster-test
```

## Working with other agent sessions

Several agent sessions (cloud sessions, sessions on review hosts, Codex) may change, build and test
this repository at once. Use the coordinator's explicit file ownership and exact-commit
handoffs, then serialize local integration. A task does not implicitly authorize a pull request
or push. Never rebase or force-push shared history. Host-specific values have single owners: image pins belong to the session on the
review host that built and smoked those images, asset locks to the session that acquired them, and
target checkouts to the repository owner. The procedure is
[`.claude/skills/multi-session-coordination/SKILL.md`](.claude/skills/multi-session-coordination/SKILL.md).

After a batch of merged pull requests, reconcile the docs with the code delta recorded in
[`docs/docs-sync.json`](docs/docs-sync.json) using
[`.claude/skills/docs-sync/SKILL.md`](.claude/skills/docs-sync/SKILL.md).

## Where things live

| Path | Contents |
| --- | --- |
| `appsec-review.toml` | Central typed configuration: jobs, steps, tasks, models, schedules, limits. |
| `src/appsec_review/` | The package: CLI, runtime, jobs, retrieval, MCP server, Dagster adapter. |
| `containers/` | Tool and base image definitions, pinned asset locks, build launchers. |
| `deploy/dagster/` | Compose stack, bootstrap, lifecycle, and verification scripts. |
| `tools/` | cve-bin-tool database builder and repository utilities. |
| `rules/` | Checked-in rules: SEI CERT and Semgrep packs, C++ CERT CodeQL mappings, PMD, and the CodeQL graph-export query pack (`codeql-graph-export/`); mounted read-only in Dagster. |
| `pipeline/` | Review-worker guidance: governing rules, personas, stacks, roles, tasks, the guidance registry, and registered runtime skills (`pipeline/skills/`). |
| `.claude/skills/` | Canonical development skills for agents working on this repository; never loaded by jobs or shipped in runtime images. |
| `.agents/skills/` | One pointer skill that sends Codex, Gemini CLI, Copilot and Cursor to `.claude/skills/`. |
| `data/reference/` | Committed reference data (OWASP standards and the security-tag taxonomy). |
| `data/feeds/` | Synced feed snapshots (local, ignored). |
| `targets/` | Review target checkouts (local, ignored). |
| `runs/` | Run receipts, logs, resolved configuration, and `runs/metadata/` host pointers (local). |
| `docs/` | Architecture, operations, schemas, and reviews. Start at `docs/agent-reader.md`. |
| `tests/` | The pytest suite. |
| `test/tmp/` | Disposable pytest temporary and cache state (local). |

An MCP stdio server for retrieval is installed as `appsec-review-mcp`; see
[`docs/operations/retrieval-mcp.md`](docs/operations/retrieval-mcp.md). It serves external clients;
review cells reach the same tools in-process (see
[`docs/architecture/retrieval-surfaces.md`](docs/architecture/retrieval-surfaces.md)).
