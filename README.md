# appsec-review

Evidence-backed, multi-language application-security review platform. `appsec-review` executes a
deterministic graph of **69 registered semantic jobs** (`67` `review_graph` declarations—`50`
enabled by default and `17` opt-in—plus internal build iteration and standalone threat-feed
synchronization) against a pinned local checkout or composed multi-repository system.

Rather than returning unfiltered scanner output or ungrounded LLM chat, `appsec-review` grounds discovery in
isolated container builds, compiler AST/IR/symbol capture, CodeQL relational exports, universal
Tree-sitter AST/CFG + Alternate CPG slices, Lean 4 formalization & forked finding verification,
opt-in ESBMC and CBMC bounded model checking, Ghidra binary
decompilation, SPDX 2.3 + vendored native SBOM reachability, OWASP ASVS 5.0.0 control assessment
(`FM-*` → MITRE CWE/CAPEC/ATT&CK), and automated DFD & STRIDE threat modeling. Three discovery
cohorts—the **SAST-blind Independent Hunt Club** ([`job_independent_review_club`](docs/architecture/independent-review-club.md)),
**SAST-seeded Lane A** (`lead_review`), and **threat/control-gap Lane B** (`hunt_review`)—stream
through `CooperatingStagePipeline` and lock-free `AtomicMaildirSpool` into
adversarial Blue falsification (`blue_control`, `blue_reachability`), session-isolated R6 blind
predicate verification (`independent_verifier`), and pure deterministic R5 adjudication
([`job_inference_security_review`](docs/architecture/inference-security-review.md)), while forked
[`job_lean_finding_verification`](docs/architecture/lean-formalization-verification.md) checks
candidate obligations in offline `tool-lean` and
[`job_source_only_judgment`](docs/operations/job_source_only_judgment.md) judges each finding from
its text and the source code alone. Every job seals
immutable outputs under `runs/<run-id>/jobs/<job_id>/<instance>/attempt_<NNNN>/` and flips an
atomic `current -> attempt_<NNNN>` symlink on completion ([job interchange](docs/architecture/job-interchange.md)).
Missing, skipped, or failed coverage is recorded as a named gap in `gaps.jsonl`, never as a clean result.

### Documentation Entrypoints

- **[User Guide (`docs/user-guide.md`)](docs/user-guide.md)** — operator and engineering guide:
  problem statement, 6-stage pipeline walkthrough, analyzer and language matrices, all 18 model
  profiles (including `copilot-prod-neon`, `copilot-prod-neon-hydrogen`,
  `copilot-prod-opus-5.6`, `copilot-prod-neon-no-build`, `copilot-prod-hybrid`, `fast-triage`, and
  `copilot-fast-triage`), Day-1 host setup, Day-2 operations/monitoring/recovery, and deliverable
  triage.
- **[Developer Guide PDF (`docs/developer-guide.pdf`)](docs/developer-guide.pdf)** — architecture,
  job contracts, runtime guidance, container packaging, quality gates, testing tiers, and
  development workflow (LaTeX source: [`docs/developer-guide.tex`](docs/developer-guide.tex);
  rebuild via [`scripts/build-developer-guide.sh`](scripts/build-developer-guide.sh)).
- **[Executive Overview (`docs/overview.md`)](docs/overview.md)** — one-page summary of how a
  review run works and what its trust boundaries enforce.
- **[Lean 4 Formalization & Forked Verification (`docs/architecture/lean-formalization-verification.md`)](docs/architecture/lean-formalization-verification.md)**
  and **[Lean Operations Runbook (`docs/operations/lean-formalization-verification.md`)](docs/operations/lean-formalization-verification.md)**
  — baseline `formalization/` verification, forked finding verification, epistemic verdicts, and
  offline `tool-lean` provisioning.
- **[Review Startup & Flags (`docs/operations/review-startup.md`)](docs/operations/review-startup.md)**
  and **[Operator Scripts (`docs/operations/operator-scripts.md`)](docs/operations/operator-scripts.md)**
  — launch flags, TOML feature gates, and `scripts/` stack/review wrappers.
- **[Architecture Index (`docs/architecture/README.md`)](docs/architecture/README.md)**,
  **[Operations Index (`docs/operations/README.md`)](docs/operations/README.md)**, and
  **[Documentation Portal (`docs/README.md`)](docs/README.md)**.
- **Repository-agent governance:** rules for agents modifying this repository live solely in
  [`AGENTS.md`](AGENTS.md); [`docs/agent-reader.md`](docs/agent-reader.md) provides navigation only.

### Key Capabilities at a Glance

- **External assumptions and Lean history:** [Track declaration dependencies](docs/operations/job_lean_history.md)
  with the opt-in `job_lean_history`. It compares submitted revisions and evidence references
  with accepted baseline metadata. A match means unchanged metadata, not a proof or source verdict.
- **Collecting findings for Lean to decide:** [`job_lean_claim_intake`](docs/operations/job_lean_claim_intake.md)
  turns vulnerability lists, SARIF files and the run's own findings into one set of claims, and
  follows earlier claims to changed code. It is opt-in and decides nothing itself.
- **Continuing after the code changed:** [`job_lean_round_record`](docs/operations/job_lean_round_record.md)
  saves every claim with its result and evidence. A later run can start from there and keeps only what still
  holds. It is opt-in.
- **Lean 4 formalization & forked finding verification:** [`job_lean_formalization`](docs/operations/job_lean_formalization.md)
  verifies target `formalization/` Lake packages asynchronously off the indexing critical path
  (pure-Python `check-sources.sh` SHA-256 excerpt verification, `coverage.md` `Partial`/`Excluded`/`Unsupported`
  & Whole-Value vs. Projection scope parsing, offline `lake build` + `leanchecker` + `#print axioms`
  replay, and sealed `lean_build_cache` `.olean` publication), while
  [`job_lean_finding_verification`](docs/operations/job_lean_finding_verification.md) forks
  candidate/adjudicated findings through `lean_obligation_writer` and offline `tool-lean`
  (pre-compiled stdlib + Mathlib `.olean` cache, hard `2 CPU / 4 GiB` caps, `-M 3072`, `-T 200000`,
  3-layer non-halting `COMPLETED_WITH_GAPS` fault barrier) to emit `COUNTEREXAMPLE_CHECKED`
  witnesses and distinguish `SOURCE_PROPERTY_PROVEN` (`EXCERPT_SHA256_VERIFIED` whole-value models)
  from `MODEL_PROVEN` (`SOURCE_CORRESPONDENCE_ASSUMED`) projections
  ([architecture](docs/architecture/lean-formalization-verification.md)).
- **Streaming 3-cohort inference, multi-area Hunt & warm SDK execution:** `CooperatingStagePipeline`
  and lock-free `AtomicMaildirSpool` stream claims across SAST-blind Independent Hunt Club
  ([`job_independent_review_club`](docs/architecture/independent-review-club.md)), Lane A, multi-area
  Lane B Hunt units, Blue falsification, and R6 blind verification, paired with dynamic OWASP
  worker batching, verifier-distinct `copilot-prod-hybrid` / `copilot-prod-neon` / `fast-triage` /
  `copilot-fast-triage` profiles, and per-thread warm `CopilotClient` SDK daemons (`worker_scope()`).
- **Second opinion from the source code alone:**
  [`job_source_only_judgment`](docs/operations/job_source_only_judgment.md) asks one AI per finding, in a
  conversation of its own, whether the finding is real, not real or can't be told. The AI sees only the
  text of the finding and the target's source, never what a tool or a reviewer concluded. The verdict is
  recorded beside the review and marked in the report where the two differ. It changes no finding.
- **Global LLM structured-response contracts, input verification & 3-retry remediation:** Every
  structured LLM request across all model-calling jobs embeds an up-front
  `appsec-review/llm-response-contract/1` specification compiled by `response_contract.py` (closed
  JSON skeletons, allowed enum values with per-token semantic definitions from `enum_meanings.py`,
  and cross-field/citation relational invariants), verifies and deterministically normalizes
  input/handoff shapes (`LLM_INPUT_SHAPE_REMEDIATED`), and transitions into an in-place
  `[turn_limits].response_remediation_attempts = 3` validation-feedback loop
  ([`docs/architecture/llm-response-remediation.md`](docs/architecture/llm-response-remediation.md))
  providing the model its offending output, exact JSONPath/line fault diagnostics, and full
  contract before faulting or degrading.
- **Non-executing PoC, opt-in sandbox & validated exact-patch remediation:** [`job_poc_generation`](docs/operations/poc-generation.md)
  authors in-memory unit-test fixtures paired with safe negative controls, Lean counterexample
  witnesses, and slim reproducers (`appsec-review/poc-slim-reproducer/1`) across nine languages (`cpp`, `java`, `javascript`,
  `python`, `ruby`, `go`, `csharp`, `rust`, `php`), verified by deterministic lexical/Python-AST/Clang-AST
  policy checks and default-enabled offline C/C++ object and sanitizer compile replay
  (`build.compile_check = true`, enriched with `peelf_dissection/1` `compiled_functions`; never
  executed by default, with strictly opt-in `execute_in_sandbox = true` container reproduction and
  post-patch re-verification).
  [`job_remediation_planning`](docs/operations/remediation.md) and `job_remediation_validation`
  use `WireCodec` canonicalization and `compiled_binary_facts` to produce inert byte-offset patches
  (`appsec-review/remediation-exact-patch/1`), blinded unified-diff semantic reviews, multi-language
  static checks, and offline `-fsyntax-only` baseline-versus-patched compiler checks.
- **Interactive workbench, HTML suite truth-audit gate, executive reports, dossiers & OpenVEX:** Behind one
  deterministic [`job_final_publication_gate`](docs/operations/final-report.md),
  `job_final_report_publication` renders technical report `/4` (ranked by severity, ship-block
  status, chain membership, verified PoC tier, and validated fix tier, with SAST-blind Club
  statistics and a 10-stage `appsec-review/effectiveness-funnel/1` header), interactive single-file
  developer workbench HTML (`final-report.html`, CSP-locked), radar `/2` (`null` → **N/A**, never
  fake zero), compact visual `Candidate A`, `Candidate B`, and `Candidate C` executive reports, and
  SARIF 2.1.0, while [`truth_audit.py`](src/appsec_review/reporting/suite/truth_audit.py) enforces
  read-only ground-truth metrics parity and zero placeholder, `NaN`/`undefined`, or
  redaction-corruption drift across generated executive, candidate, detailed-finding, threat-model,
  and suite HTML deliverables; `appsec-review export-github` packages PR review comments, GitHub Issues, and Code
  Scanning SARIF (`appsec-review/github-export-bundle/1`);
  [`job_detailed_finding_report`](docs/operations/job_detailed_finding_report.md) pairs each
  confirmed defect with `3a` (taint/invariant), `3b` (call-fanout from `alternate_cpg` or headless
  `tool-exe-viewer` `peelf_viewer` v1.1.0), and `3c` (function CFG) diagrams;
  [`job_dossier_publication`](docs/operations/dossier-publication.md) builds protected developer
  dossiers (up to `128 MiB`); and [`job_openvex_export`](docs/operations/openvex-export.md) emits
  standalone affected-only OpenVEX statements.
- **Seeded formal & multi-platform build lanes:** Opt-in [ESBMC bounded model checking](docs/architecture/esbmc-bounded-analysis.md)
  ([operations](docs/operations/job_esbmc_analysis.md), disabled by default; enable via `--esbmc`,
  `APPSEC_REVIEW_ESBMC=true`, or TOML `jobs.job_esbmc_analysis.settings.enabled = true`) checks the C and
  modern C++ functions that contain scanner findings. Opt-in
  [CBMC bounded model checking](docs/architecture/cbmc-bounded-analysis.md)
  ([operations](docs/operations/job_cbmc_analysis.md), disabled by default; enable via `--cbmc`,
  `APPSEC_REVIEW_CBMC=true`, or TOML `jobs.job_cbmc_analysis.settings.enabled = true`) explores
  accepted C/C++98 scanner seeds. Both give conditional review context: "no bug found within the
  bounds" is never reported as proven safe. Build discovery separates recipe-independent whole-bundle **graph/2**
  from immutable selection/refinement receipts ([build topology](docs/architecture/build-topology-and-iterations.md),
  [static build-environment analysis](docs/operations/build-environment-analysis.md)). Windows C++
  targets can opt into a separately commissioned [native MSVC worker](docs/operations/windows-msvc-build.md),
or [declare their own Windows build script](docs/operations/job_project_build.md#windows-build-script-declarations-and-imported-codeql-runs)
that runs in a Windows container and captures a CodeQL database during the build.
- **Leaving known results out of the reports:** a [risk exceptions list](docs/operations/risk-exceptions.md)
  names rules and findings your team has accepted. `scripts/apply-risk-exceptions.sh --run <run-id>` makes a
  finished run's reports again without them; it starts no job and calls no model.
- **Sending results to a separate repository:** [`job_results_repository_push`](docs/operations/job_results_repository_push.md)
  is off by default. When enabled, it runs after all reports and pushes them to the repository you configure.
- **Offline benchmark & decision-quality scoring:** Post-run efficacy archival emits target-grouped
  Run-over-Run and Smoke Scorecards, while the offline
  [decision-quality report](docs/operations/smoke-scorecard.md#decision-quality) and
  [paired comparisons](docs/operations/smoke-scorecard.md#paired-decision-comparison) evaluate
  human-graded [decision labels](docs/operations/decision-grades.md) without exposing answer keys to
  any review worker.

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
| Claude Code CLI (`claude`), signed in; or the GitHub Copilot SDK (`copilot-sdk`, `.[copilot]`) | `dev`, `wsollers1-dev`, `prod`, and `fast-triage` use `claude-cli`; the fourteen `copilot-*` profiles (including `copilot-prod-neon`, `copilot-prod-hybrid`, and `copilot-fast-triage`) use a dedicated `COPILOT_HOME` login isolated from Git/`gh` tokens. An unavailable model blocks intake. |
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
| Claude Code CLI `claude` on `PATH` (`provider = "claude-cli"`) or GitHub Copilot SDK (`provider = "copilot-sdk"`, `pip install -e ".[copilot]"`) | Model calls for the selected runtime profile | `appsec-review.toml`, `profiles/*.toml`, `src/appsec_review/inference/` |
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
| `copilot` extra (`github-copilot-sdk==1.0.25`) | Host-side Copilot SDK runtime, catalog verification (`copilot_sdk.verify()`), and direct CLI runs using `copilot-*` profiles; the Copilot Dagster overlay image installs its own pinned set | `pyproject.toml`, `deploy/dagster/requirements.copilot.txt` |
| `dagster` extra (`dagster`, `dagster-postgres`, `dagster-webserver`, all pinned) | Dagster tests on the host; otherwise they are skipped. The deployment image installs its own pinned set | `pyproject.toml`, `deploy/dagster/requirements.txt` and `requirements.lock.txt` |
| `rulepacks` extra (`PyYAML==6.0.3`) | Validating or evaluating `rules/sei-cert/` without the full `test` extra | `pyproject.toml` |
| Docker Compose v2 plugin | The Dagster stack | `deploy/dagster/compose*.yaml` |
| Commissioned bounded-builder service, immutable local BuildKit image, Docker/Skopeo and verified native cgroup-v2 limits | Required dependency or CodeQL derived images when no eligible prepared image exists; package-network recipes also need isolated operator egress. Not provisioned or enabled by this repository change | `review_policy.image_builder`; [performance and assurance](docs/operations/performance-assurance.md#scheduling-and-limits) |
| Host `semgrep` or `opengrep` (or `APPSEC_REVIEW_SEMGREP` / `APPSEC_REVIEW_OPENGREP`) | Rule-pack engine tests (skipped without it; some use the pinned Semgrep image instead) | `src/appsec_review/rulepacks/sei_cert/engines.py`, `tests/test_semgrep_rules.py`, `tests/test_cpp_cert_rules.py` |
| `bash`, and `pwsh` | The launcher-parity test (skipped without both) | `tests/test_container_builds.py` |
| `java` and `APPSEC_GRADLE_HOME` | Gradle provenance test | `tests/unit/job_language_build/test_gradle_provenance.py` |
| `APPSEC_LIVE_SEEDED_CLANG=1`, `clang++-18` for the compiler check, and the built `tool-native-cpp`, `tool-clang-static-analysis` and opt-in `tool-joern` images (`job_cpg_analysis` and `job_svf_alias_analysis` are disabled by default in favor of universal Tree-sitter CFG + Alternate CPG) | `tests/live/test_seeded_clang_live.py` | that file |
| `APPSEC_RUN_LIVE_INFERENCE=1` and a signed-in `claude` | Live model recipe inference in `tests/acceptance/job_language_build/test_live_build_toolchains.py` | that file |
| `APPSEC_REVIEW_SIGNING_INTEGRATION=1`, `/usr/bin/openssl`, a Docker daemon with buildx and the local `appsec-review/base-python:3.12-bookworm` image (never pulled) | Real-OpenSSL image and module signing tests: signed image launch through `ContainerExecutor`, module enforcement in a container built like the Dagster runtime stage, the isolated host bootstrap, `--all-pinned --builder-service-config`, the container self-check against real containers and (Windows only) NTFS key custody | `tests/integration/signing/` |
| `APPSEC_MULTI_VULN_WORKSPACE`, `APPSEC_CPP_ACCEPTANCE_TARGET`, `APPSEC_REVIEW_BUILDENV_PINS=local` | Live code-graph, C++ acceptance and build-image tests | `tests/live/test_code_graph_live.py`, `tests/orchestration/dagster/test_post_build_security.py`, `tests/acceptance/job_project_build/test_family_project_builds.py` |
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
scopes are recorded as coverage gaps. Databases built from Windows code can be analyzed in a
[Windows container](docs/operations/codeql-analysis.md#windows-analysis-container); the Linux image is
still required.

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

A build reads and writes many files, and Linux keeps them in memory as disk cache. To limit that cache for
the stack, use the [WSL disk cache limit](deploy/dagster/README.md#wsl-disk-cache-limit). After setup,
`scripts/host-limits.sh` shows how much of the host a review may use and helps you change it; see
[host-limits](docs/operations/operator-scripts.md#host-limits).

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

[`containers/catalog.toml`](containers/catalog.toml) is the inventory of every image (`69` catalog
entries; `52` enabled runtime images: `37` tool images including manual `tool-lean` and `tool-esbmc`,
`4` shared runtime bases, and `11` language build environments under `containers/buildenv/` built on a shared
native toolchain image). The Bash and PowerShell launchers call the same engine,
[`containers/build.py`](containers/build.py). Downloads are checked against `assets.lock.json`
before each build, and Docker build steps run without network access. Results go to
`runs/container-builds/<run-id>/`. To provision the manual Lean 4 + Mathlib `.olean` image on a
review host, run `python3 containers/build.py build tool-lean` followed by
`appsec-review update-image-pins --include-manual --write` (see
[`docs/operations/lean-formalization-verification.md`](docs/operations/lean-formalization-verification.md)
and [`containers/README.md`](containers/README.md)).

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

The headless binary-dissection and flow-graph image (`tool-exe-viewer`, shipping `peelf_viewer`
v1.1.0) comes from the standalone `exe_viewer` repository at
`https://github.com/wsollers/exe_viewer`. Its Linux amd64 release archive is pinned by byte size
and SHA-256 in [`containers/tools/exe-viewer/assets.lock.json`](containers/tools/exe-viewer/assets.lock.json)
and fetched automatically when you run `containers/build-all.sh build tool-exe-viewer` (Windows:
`containers/build-all.ps1 build tool-exe-viewer`). See
[`containers/tools/exe-viewer/README.md`](containers/tools/exe-viewer/README.md) for details.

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
`runs/<run-id>/jobs/job_third_party_data_sync/default/attempt_<NNNN>/status.json` and `gaps.jsonl`
rather than assuming the data is current.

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
TOML-only feature gates. The direct CLI (`GraphRunner`, `max_workers = 4` parallel ready-DAG dispatch by default) and Dagster
use the same enabled semantic graph from
[`orchestration.topology`](src/appsec_review/orchestration/topology.py), projected from typed
job input and scheduling contracts. Both schedule independent ready branches concurrently under
their respective worker/pool caps. The [generated inventory](docs/generated/inventory.json)
and [canonical job pages](docs/operations/README.md) describe declarations, not observed run coverage.
Standalone maintenance and internal build transactions are not unconditional graph nodes.

Enabled completion producers run before one certified gate, with post-gate report publication,
detailed finding reports, and OpenVEX export running as independent graph peers:
the report consumes only the gate snapshot, never OpenVEX output.

Start a review from the repository root with the virtual environment active (or use `quick-review`
for a local directory review without Dagster or Postgres):

```bash
appsec-review start --target targets/appsec-multi-vuln
appsec-review quick-review targets/appsec-multi-vuln --profile copilot-fast-triage --max-workers 4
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
python scripts/live-run-report.py --run-id <run-id>   # read-only HTTP dashboard on 127.0.0.1:8765
```

Explain and then perform a topological resume or targeted job restart (pass `--system <id>`
instead of `--target` for a system run). `plan-resume` and `plan-repair` are read-only:

```bash
appsec-review plan-resume --run-id <run-id> --target targets/appsec-multi-vuln
appsec-review plan-repair --run-id <run-id> --target targets/appsec-multi-vuln --restart-from-job job_target_catalog
appsec-review resume --run-id <run-id> --target targets/appsec-multi-vuln
appsec-review resume --run-id <run-id> --target targets/appsec-multi-vuln --restart-from-job job_target_catalog
```

**Job is the atomic recovery boundary** ([Recovery and repair](docs/operations/recovery-repair.md)).
Completed upstream jobs with reusable `current/status.json` (`SUCCEEDED`, `COMPLETED_WITH_GAPS`,
or `NOT_APPLICABLE`) and matching `job_config_sha256` + `source_fingerprint` are preserved
(`REUSE`), while `--restart-from-job` (alias `--force-from`) unlinks `current` across that job and
its transitive `Job.consumes` / `schedule_after` descendants so they re-execute cleanly in a new
`attempt_<NNNN>/` directory (`RUN`) without deleting historical attempts. `plan-repair`,
`plan-resume`, and `select-job-tests` explain recovery and test selection without executing work;
`start --collection-only` stops cleanly at `job_review_data_indexing` (`wave1_collection`).

Other options: the global `--config <path-or-file-URI>` and `--profile <name>` (before the
subcommand) select configuration and model profile; `logs` also filters by `--step`, `--task`, and
`--attempt`; `plan-resume` and `plan-repair` accept `--restart-from-job <job-id>`;
`start`, `quick-review`, and `run` also accept `--no-build` (source-only review) and
`--cbmc` / `--no-cbmc` (or `APPSEC_REVIEW_CBMC=true|false`) to override `job_cbmc_analysis`
(disabled by default) and `--esbmc` / `--no-esbmc` (or `APPSEC_REVIEW_ESBMC=true|false`) to override
`job_esbmc_analysis` (disabled by default); `appsec-review quick-review <target> [--profile <name>] [--max-workers 4] [--run-id <id>] [--skip-preflight-gates] [--skip-image-pin-check] [--decompile-binaries] [--no-build] [--cbmc|--no-cbmc] [--esbmc|--no-esbmc]`
runs or resumes a local review without Dagster/Postgres; and
`appsec-review run <job-id> [--run-id <run-id>] [--trigger manual|schedule] [--no-build] [--cbmc|--no-cbmc] [--esbmc|--no-esbmc]` dispatches one job,
optionally into an existing run. Five further subcommands run outside a review graph:
`appsec-review export-github --run-id <id> [--output-dir <dir>] [--repo owner/repo] [--pr <N>] [--commit-sha <sha>] [--ref <ref>] [--diff-file <patch>]`
(exports `appsec-review/github-export-bundle/1` PR review comments, GitHub Issues, and Code
Scanning SARIF payloads from certified gate/report artifacts),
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
the single final gate by default for new reviews. PoC generation performs nonexecuting multi-language
policy/AST validation and default-enabled native object/sanitizer compile replay
(`build.compile_check = true`). Remediation validation distinguishes lexical, AST and compiler
assurance instead of claiming every language was compiled.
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
| `dev` (default) | [Central configuration](appsec-review.toml) | Development sizing (`claude-cli`: Haiku 5.5 primary, Sonnet 5.5 planner/verifier); not a production environment |
| `wsollers1-dev` | [WSOLLERS1 dev profile](profiles/wsollers1-dev.toml) | Inherits `dev` models with raised `64k`/`8k` 8-turn OWASP budgets (`-dev` override eligible) |
| `prod` | [Production profile](profiles/prod.toml) | Claude CLI 3-way production profile (`claude-fable-5-2` discovery/judge + `claude-sonnet-5-5` `blue` + `claude-opus-5-5` `verifier`; `ship_blocking` eligible) |
| `fast-triage` | [Claude fast-triage profile](profiles/fast-triage.toml) | Bounded 45-minute (`2,700s`), `1,500`-turn, `50M`-token Claude CLI triage (`4` teams, `40` packages, Club disabled, 3-way Fable/Sonnet/Opus `ship_blocking` distinctness) |
| **`copilot-prod-neon`** | [Copilot tri-family Neon/Opus/Astra](profiles/copilot-prod-neon.toml) | **Recommended tri-family Copilot production profile:** `gemini-4-neon` (`high` on discovery, `inside_out`, reconciliation, conflict-gated `adjudication_judge`, PoC; `medium` on hunt `planner`, OWASP `direct` assessment & remediation writer; `<=200K` in / `32768` out, `300-360s`, 3-tier timeout ladder + `gemini-4-hydrogen` `high` refusal/timeout rescue) + two blind verifiers for every claim, `claude-opus-5.6` and `gemini-4-neon` (`high`, `<=200K` in / `64000` out): only a claim both confirm is a verified issue + `gpt-6.3-astra` (`high`, `<=256K` in / `128K` out, `300-360s`) for target/build planning, post-build, SCA, triage, Club `outside_in`, Blue falsification, and blinded review |
| **`copilot-prod-neon-hydrogen`** | [Copilot Neon-primary / Hydrogen-failover](profiles/copilot-prod-neon-hydrogen.toml) | **Astra-free Copilot production profile:** `gemini-4-neon` across primary/discovery/adversarial/judge/Club/PoC/remediation/Lean roles + `gemini-4-hydrogen` (`high`) on `independent_verifier`, OWASP `reviewer`, and automatic Attempt-3 timeout / Attempt-2 cyber-refusal failover (`<=200K` in / `32768` out, `300-360s`, `max_attempts = 3`, `require_distinct_model_for_ship_blocking = true`, Lean `max_candidates = 300`) |
| **`copilot-prod-opus-5.6`** | [Copilot Claude Opus 5.6 prod](profiles/copilot-prod-opus-5.6.toml) | **Apples-to-apples Opus 5.6 production counterpart to `copilot-prod-neon-hydrogen`:** `claude-opus-5.6` across every primary, analytical, reviewer, Club, PoC, remediation, and Lean role (`high` on analytical/adversarial/verifier/judge/reviewer/PoC/Lean, `medium` on build, OWASP worker, triage, hunt planner, Club `fast`, and remediation writer; `<=200K` in / `32768` out, `480s`, `max_attempts = 3`, Lean `max_candidates = 300`) with `gemini-4-hydrogen` (`high`) on `models.fallback` for Attempt-2 cyber-refusal failover and `require_distinct_model_for_ship_blocking = false` |
| **`copilot-prod-neon-no-build`** | [Copilot tri-family Neon source-only](profiles/copilot-prod-neon-no-build.toml) | Controlled source-only (`[build_capture] mode = "disabled"`, equivalent to `--profile copilot-prod-neon --no-build`) A/B counterpart to `copilot-prod-neon` for measuring the security value added by building |
| **`copilot-prod-hybrid`** | [Copilot role-specialized hybrid](profiles/copilot-prod-hybrid.toml) | Tri-family Copilot production profile with the `gemini-4-neon` discovery/planner and `gpt-6.3-astra` triage/blue/reviewer routing of `copilot-prod-neon`, but one `independent_verifier` (`claude-sonnet-5.5`) |
| `copilot-fast-triage` | [Copilot fast-triage profile](profiles/copilot-fast-triage.toml) | Bounded 45-minute (`2,700s`), `1,500`-turn, `50M`-token Copilot triage (`4` teams, `40` packages, Club disabled; `gemini-4-carbon` discovery + `gpt-6.3-astra` `blue`/`verifier`, `ship_blocking` eligible) |
| `copilot-prod` | [Copilot Sonnet/Opus profile](profiles/copilot-prod.toml) | Copilot `claude-sonnet-5.5` primary + `claude-opus-5.5` `strong` verifier/judge (retains inherited Claude CLI `planner`/`verifier` per [T-5270](docs/TODO.md)) |
| `copilot-carbon-prod` | [Copilot Gemini 4 Carbon prod](profiles/copilot-carbon-prod.toml) | Uniform `gemini-4-carbon` (`high`, `800k`/`256k`) across all model-calling jobs |
| `copilot-prod-astra-6.2` | [Copilot GPT 6.2 Astra prod](profiles/copilot-prod-astra-6.2.toml) | Uniform `gpt-6.2-astra` (`high`, `800k`/`256k`) across all model-calling jobs |
| `copilot-prod-opus-5.5` | [Copilot Claude Opus 5.5 prod](profiles/copilot-prod-opus-5.5.toml) | Uniform `claude-opus-5.5` (`high`, `800k`/`256k`) across all model-calling jobs |
| `copilot-dev` | [Copilot Haiku dev profile](profiles/copilot-dev.toml) | Copilot `claude-haiku-5.5` on overridden slots with prod-scale budgets (inherited Claude `planner`/`verifier` per [T-5270](docs/TODO.md)) |
| `copilot-dev-astra-6.2` | [Copilot Astra 6.2 comparison](profiles/copilot-dev-astra-6.2.toml) | Controlled equal-capacity (`teams = 4`) comparison using `gpt-6.2-astra` / `high` |
| `copilot-dev-gemini` | [Copilot Gemini comparison](profiles/copilot-dev-gemini.toml) | Controlled equal-capacity (`teams = 4`) comparison using `gemini-4-carbon` / `high` |
| `copilot-dev-opus-5.5` | [Copilot Opus 5.5 comparison](profiles/copilot-dev-opus-5.5.toml) | Controlled equal-capacity (`teams = 4`) comparison using `claude-opus-5.5` / `high` |

For Copilot installation, separate-account login, catalog verification and deployment commands, see
[Copilot with a separate GitHub identity](docs/operations/model-profiles.md#copilot-with-a-separate-github-identity)
and [Section 4 of the User Guide](docs/user-guide.md#4-runtime-model-profiles-and-selection-guide).
`dev`, `wsollers1-dev`, `prod`, and `fast-triage` use `claude-cli`. `copilot-prod-neon`,
`copilot-prod-neon-hydrogen`, `copilot-prod-opus-5.6`, `copilot-prod-neon-no-build`, `copilot-prod-hybrid`,
`copilot-fast-triage`, `copilot-carbon-prod`, `copilot-prod-astra-6.2`,
`copilot-prod-opus-5.5`, and all three `copilot-dev-*` comparison profiles resolve 100% of active
model slots through `copilot-sdk` (`10B` input / `1B` output aggregate token ceilings on full
profiles, `7` review teams, and no limit on the total time of the inference review). They run `6`
Independent Review Club teams in the `neon` and `hybrid` profiles and `copilot-prod-opus-5.6`, and `4` in
the other single-model profiles. `copilot-prod-neon`, `copilot-prod-neon-no-build` and `copilot-prod-hybrid`
allow `14` club calls at once (`8` Neon, `6` Astra) and `max_reanalysis_bounces = 2`. `copilot-fast-triage`
is limited to `50M` tokens, `2,700s` and `4` teams, with the club off;
the two older `copilot-dev` and `copilot-prod` overlays still inherit Claude CLI `planner`/`verifier`
bindings ([T-5270](docs/TODO.md)), which the all-Copilot catalog guard refuses. `copilot-prod-neon`
and `copilot-prod-neon-no-build` check every claim with `claude-opus-5.6` and `gemini-4-neon`,
`copilot-prod-hybrid` pairs `claude-sonnet-5.5` (`independent_verifier`) against `gemini-4-neon`
and `gpt-6.3-astra` discovery (all with Attempt-3 / cyber-refusal `gemini-4-hydrogen` failover;
`model_distinct == True`, enabling `ship_blocking`), `copilot-prod-neon-hydrogen` pairs
`gemini-4-hydrogen` against `gemini-4-neon`, `copilot-fast-triage` pairs `gpt-6.3-astra`
against `gemini-4-carbon`, and `prod` / `fast-triage` pair `claude-opus-5-5` against
`claude-fable-5-2` + `claude-sonnet-5-5`, whereas uniform-model profiles retain
`ship_blocking_pending_distinct_verification` labels under
`require_distinct_model_for_ship_blocking = true`. `copilot-prod-opus-5.6` also verifies with its own
model, but turns that rule off.

```bash
scripts/stack-restart.sh --profile copilot-prod-hybrid
scripts/review-start.sh --profile copilot-prod-hybrid --target appsec-multi-vuln
APPSEC_REVIEW_PROFILE=copilot-prod-hybrid appsec-review start --target targets/appsec-multi-vuln
```

```powershell
scripts/stack-restart.ps1 -Profile copilot-prod-hybrid
scripts/review-start.ps1 -Profile copilot-prod-hybrid -Target appsec-multi-vuln
$env:APPSEC_REVIEW_PROFILE = "copilot-prod-hybrid"; appsec-review start --target targets/appsec-multi-vuln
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
exactly that image, or refuse with exit code 3. After editing code (when no Dagster run is `STARTED`), `lifecycle.py reload` is the
whole deployment step (seconds); the code location measures the new source identity at start, so
continuing a run after a fix uses `scripts/review-restart.sh`, which keeps the finished jobs, or `plan-repair`
and a targeted `--restart-from-job`, as described in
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
scripts/review-start.sh --profile copilot-prod-hybrid --target appsec-multi-vuln
scripts/review-status.sh
scripts/review-watch.sh --run DAGSTER_UUID
```

When a job failed and the fix is in the code, continue the same run; finished jobs are kept:

```bash
scripts/review-restart.sh --run-id RUN_ID --dry-run   # what is kept, what runs again
scripts/review-restart.sh --run-id RUN_ID --update    # update the checkout, reload and continue
```

To avoid paying twice for model answers when a job runs again, start the stack or the review with
`--recording reuse`; see
[reusing paid answers](docs/operations/recovery-repair.md#reusing-paid-answers-after-a-restart).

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
job publishes a sealed `current/status.json` and `current/out/` instance (or, in the first tier, a
named reason it could not run), that missing coverage is a named gap in `gaps.jsonl` and makes its
job `COMPLETED_WITH_GAPS` rather than `SUCCEEDED`, that every evidence tool has a disposition with a
reason when it did not run, that the accepted index holds no security observation, that the
run-bound configuration, hash-pinned guidance bundles and published artifacts verify, and that the
dataset publication audit has no violation.

- **No-Docker tier** (runs anywhere, about a minute). A `docker` stub that reports an unreachable
  daemon is first on `PATH`, so the tier behaves the same on a host with images. A job that needs a
  container image (or an upstream output of such a job) is recorded with the image it named, removed,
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
| `profiles/` | The 17 runtime model profile overlays (`prod`, `fast-triage`, `wsollers1-dev` and 14 `copilot-*` profiles). Other names are refused. |
| `src/appsec_review/` | The package: CLI, immutable artifact runtime, 69 semantic jobs, `RetrievalCore`, MCP server, Dagster adapter. |
| `scripts/` | Paired Bash/PowerShell operator wrappers (`stack-*`, `review-*`, `host-limits`, `apply-risk-exceptions`, `run-readiness`, `render-report`, `run-tests`), the WSL limit scripts (`configure-wsl-*.sh`) and the Windows build and CodeQL scripts, plus `live-run-report.py`, `smoke-score.py`, and `cell-outcomes.py`. |
| `containers/` | Base, build-environment, and tool image definitions (`catalog.toml`), pinned asset locks, build launchers, and `containers/tools/codeql/`. |
| `deploy/dagster/` | Compose stack (`compose.yaml`, `compose.claude.yaml`, `compose.copilot.yaml`, `compose.msvc.yaml`, `compose.lean-fleet.yaml`, `compose.host-disk.yaml`), bootstrap, lifecycle, and verification scripts. |
| `tools/` | cve-bin-tool database builder and quality-gate utilities. |
| `rules/` | Checked-in rules: SEI CERT and Semgrep packs, C++ CERT CodeQL mappings, PMD, and the CodeQL graph-export query pack (`codeql-graph-export/`); mounted read-only in Dagster. |
| `pipeline/` | Review-worker guidance: governing rules, personas, stacks, roles, tasks, the guidance registry, and registered runtime skills (`pipeline/skills/`). |
| `.claude/skills/` | Canonical development skills for agents working on this repository; never loaded by jobs or shipped in runtime images. |
| `.agents/skills/` | One pointer skill that sends Codex, Gemini CLI, Copilot and Cursor to `.claude/skills/`. |
| `data/reference/` | Committed reference data (OWASP standards and the security-tag taxonomy). |
| `data/feeds/` | Synced feed snapshots (local, ignored). |
| `targets/` | Review target checkouts (local, ignored). |
| `runs/` | Immutable per-run directories (`runs/<run-id>/jobs/<job_id>/<instance>/current`), resolved configuration, guidance bundles, telemetry, and `runs/metadata/` host pointers (local). |
| `docs/` | User Guide ([`docs/user-guide.md`](docs/user-guide.md)), executive overview ([`docs/overview.md`](docs/overview.md)), architecture, operations, schemas, reviews, and agent navigation ([`docs/agent-reader.md`](docs/agent-reader.md)). |
| `tests/` | The pytest suite. |
| `test/tmp/` | Disposable pytest temporary and cache state (local). |

An MCP stdio server for retrieval is installed as `appsec-review-mcp`; see
[`docs/operations/retrieval-mcp.md`](docs/operations/retrieval-mcp.md). It serves external clients;
review cells reach the same tools in-process (see
[`docs/architecture/retrieval-surfaces.md`](docs/architecture/retrieval-surfaces.md)).
