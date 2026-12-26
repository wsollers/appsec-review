---
title: "Produced-artifact security analysis"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_artifact_indexing", "job_artifact_security_analysis", "job_language_build"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Produced-artifact security analysis

`job_artifact_security_analysis` consumes the accepted `job_language_build` publication and the
accepted, hash-verified `job_artifact_indexing` handoff derived from it. The two handoffs must bind
the same language-build identity and target snapshot. It never walks the target tree to find
outputs. Every analyzed object must have an accepted run-relative path, SHA-256, byte count and
producer identity. Build outputs additionally bind a build unit; prebuilt target artifacts instead
bind their target-intake catalog handoff and exact target-relative path, without claiming a build
occurred. Unknown delivery status remains a coverage gap, not exclusion from conservative analysis.
Before any payload access, each capability applies the artifact's
[delivery scope lane](performance-assurance.md#delivery-scope-roles) and records a per-artifact
scope disposition. Target-lane rows reach every capability. Supply-chain rows, including installed
npm packages with role `runtime_dependency` or `build_dependency`, reach only `inventory`,
`packages`, `syft`, `grype`, `osv` and `cve_bin_tool`, with one exception: a `runtime_dependency` row of kind
`executable`, `shared-library`, `native-addon` or `native-extension` also reaches `blint`. That is
production dependency machine code, such as a retained npm `.node` addon or a shared library a
target executable names in `DT_NEEDED`, which runs with the target. `build_dependency` binaries,
including addons of dev-only npm packages, stay out of `blint`, and the builtin `native` capability
still refuses every supply-chain row. blint's declared format gate then decides tool support as
for any other row. Evidence-lane rows reach only `inventory`.
A changed path, file, handoff, or index manifest is a framework-integrity
failure and stops publication.

## cve-bin-tool: version strings in produced binaries

The `cve_bin_tool` capability (`[tools] enable_cve_bin_tool`, default on in the shipped
configuration; off records a `CONFIGURED_DISABLED` gap like Grype's `disable_grype`) runs the
catalog image `tool-cve-bin-tool` (cve-bin-tool 3.4) over each accepted binary with the verified
`cve-bin-tool-snapshot/1` database of `job_third_party_data_sync.cve_bin_tool_db_build` mounted
read-only at `/database`. Before the first scan the runner verifies the snapshot pointer, manifest
and file hashes, the build record (tool 3.4, NVD the only source, matching CVE count) and both
SQLite files (`verify_consumer`), and records `snapshot_id`, `manifest_sha256` and the
`nvd_snapshot_id` it derives from in `tool_identity.rules`. A missing or unverifiable snapshot is
the gap `verified immutable cve-bin-tool database unavailable: <reason>` on every artifact of the
capability, never a failure. The argv is `--offline --update never --disable-data-source
CURL,EPSS,GAD,OSV,PURL2CPE,REDHAT,RSD --disable-version-check --disable-validation-check
--format json --output-file /scratch/output.json /target/<name>` (asserted by
`tests/unit/job_artifact_security_analysis/test_scanners.py`); NVD is not disabled because the
snapshot's rows all carry that source and the offline flags already prevent any fetch. Exit 1 means
a CVE matched and is accepted.

The image has no `strings` command, and cve-bin-tool's built-in replacement slows down with the
square of the file size: a 187 MB DLL ran past the 600-second limit. The runner mounts
`_binary_strings.py` read-only as `/opt/tool/bin/strings`, which cve-bin-tool then uses; the same
DLL finishes in about 65 seconds.

The native JSON array is retained byte-for-byte; findings select `/0`, `/1`, and so on in that
array. The in-memory `records` wrapper is not a native document and never appears in those selectors.

Each JSON record becomes one `vulnerability_matching` finding (`tool_id: tool-cve-bin-tool`) with
`package_name`, `package_version`, `vendor`, `checker` (cve-bin-tool names its checker after the
product it matched), `advisory_id`, the `matched_paths` the version string was found in, the
snapshot's CVSS facts and `match_basis: version-string`; it projects the same
`observation.matches` pair as a Grype match, so `dependency_advisories` joins it to the pinned OSV,
NVD, KEV and EPSS snapshots and it reaches the review as a dependency lead. **A version-string match
is a lead, not a confirmed vulnerability**: it shows that a library version's own strings are in
the binary, not that the affected code is linked, reachable or unpatched. The converse holds too:
cve-bin-tool sees only the strings its checkers expect. In the C/C++ smoke target the vendored
zlib 1.2.11 is matched from its compiled objects, but the final executable drops that copyright
string at link time, the trimmed bzip2 copy lacks the `bzip2recover` strings its checker needs and
lz4 assembles its version from macros, so a clean executable scan proves nothing about them. See
[the tool image](../../containers/tools/cve-bin-tool/README.md). Those releases are instead decided
against the same snapshot's NVD CPE ranges by dependency intelligence's model-free
[native advisory lookup](dependency-intelligence.md#native-advisory-lookup-nvd-cpe-ranges)
(`native-advisory` observations shard, `match_basis: cpe-range`), which joins
`dependency_advisories` the same way.

Prebuilt objects retain content-addressed storage, but scanner invocation mounts only the selected
object read-only under its original basename in an otherwise empty target directory. This preserves
filename-sensitive tool behavior without copying payloads or mounting the whole shared object store.

The job classifies files from bounded magic bytes plus accepted producer metadata. A filename or
extension never classifies executable, object, or archive content. Supported families include ELF
and native objects/libraries, PE/COFF and managed assemblies, JVM class and archive outputs,
Node/Python/PHP packages and generated bundles, WebAssembly modules, and bounded archives. Media and
asset files are classified into family `media-asset` with a category-prefixed format (`image-png`,
`audio-ogg`, `font-truetype`, `model-fbx`, `texture-dds`, ...) from the typed declarations in
`appsec_review.media_assets`: by content first, and by suffix only when the bytes matched no other
format and the suffix names a media format and nothing else. Ambiguous suffixes (`.obj`, `.mod`,
`.ts`, `.pak`, `.bin`, ...) are never a fallback; a Wavefront `.obj` is recognized only from its
geometry directives, so an ELF or COFF `.obj` stays a native object. Archive inspection reads directory
metadata without extracting or executing members. Traversal, absolute paths, links, excessive
member count or size, expansion ratios, corrupt containers, and unsupported formats become precise
coverage gaps.

Universal Mach-O headers (32/64-bit architecture tables, either byte order) are checked with
bounded architecture counts, nonoverlapping in-file slices, alignment, and matching thin-header
CPU identities. The shared `CAFEBABE` magic is not sufficient to call a file Java: the bounded
Java constant-pool/header structure distinguishes it. Invalid or over-bound universal headers
remain explicit classification gaps, not SpotBugs inputs. Valid universal files use the existing
`macho` native scanner support; builtin Mach-O security assessment still requires a pinned scanner.
When a valid JVM header/constant-pool prefix outgrows the classification probe, it remains a
`jvm-class` candidate for SpotBugs with `classification_complete: false` and an explicit probe gap.
This does not validate the unread class contents. Malformed inspected entries or lengths beyond
the actual file remain invalid rather than being disguised as probe exhaustion. No larger
classification read is performed, and the partial-classification gap travels with the scan.
WebAssembly memory/table presence and feature summaries include imports as well as definitions,
while the separate `imports`, `memories` and `tables` lists preserve their origins. Memory64
limits retain their full unsigned width; truncated or invalid limits are parse gaps.
The builtin Wasm reader also checks for unread bytes after its 16 MiB bound. Even when that prefix
ends exactly at a section boundary, a truncated input publishes only `input_complete: false`,
the inspected byte count and coverage gaps, not negative resource or feature facts about the
unread suffix. An entire module ending exactly at the bound remains inspectable.

## Builtin artifact-risk candidates

The existing `native` and `packages` tasks publish bounded `security_risks` through the same
per-finding normalizer, native-result retention, observation index and artifact relations as
scanner findings. Native ELF inspection reports ET_EXEC and executable-stack indicators, and
missing PT_GNU_RELRO only after reading the complete bounded program-header table. Absent symbol
strings never establish missing stack canaries. Invalid, truncated, absent or over-bound header
tables are named coverage gaps; symbol/loader/canary assessment still requires a pinned scanner.

Package inspection reads first-level regular UTF-8 configuration members of accepted ZIP/TAR
containers without extracting or executing them. Selected members have suffix `.yaml`, `.yml`,
`.json`, `.toml`, `.ini`, `.cfg`, `.conf`, `.properties` or `.env`, or basename `Dockerfile`/`.env`.
This is the declared text-inspection scope, not filename-based binary-format classification.
Archive custody checks precede reads. Member count, per-member bytes and aggregate bytes retain
the configured archive limits; each selected text read is additionally bounded to 1 MiB.
Oversized/undecodable members, duplicate paths, unsafe entries and unsupported archive readers
remain gaps. No nested archive traversal or dependency/vulnerability matching is implied.

These are **unrated review candidates**, not proof of active configuration, usable credentials,
exploitability or severity. Only the rule, member/binary identity and redacted message are
published; matching values are not copied. `severity` remains null and `severity_hint` unknown
with `severity_missing_or_unrated`. Native selectors resolve to the retained builtin observation's
`security_risks` entries. The index's common metadata retains the exact rule identity even when
generic display-field redaction hides a secret-related label. Reported scanner severity is
preserved, never upgraded because a rule name contains NX, CANARY or another high-risk token.

Prioritization keys artifact leads by their observation and artifact/subject identity, including
distinct repeated findings, rather than null source locations. It carries the original native
evidence references and retains unknown severity. Artifact paths do not become invented source
spans; conflicting duplicate identities are rejected instead of selecting the last row.

## Immutable scan reuse

Each execution has separate protected stream storage, including repeated invocations within one
attempt. The executor's own `containers/<input-token>/<invocation-id>/` directory is unique too:
native reports and `execution.json` are not overwritten by a rerun or a fresh runner object.
Separating retained diagnostic copies alone would not preserve those native execution references.
Result JSON is published without replacement at
`data/artifact-security/shards/<capability>/<result-sha256>/result.json`. A complete declared release
identity permits an immutable input-fingerprint checkpoint to reference those exact result bytes.
Checkpoint metadata under `data/artifact-security/checkpoints/` belongs to protected
`artifact_scanner_io`; it is not finding evidence. Without complete releases a fresh scan is
required, never an overwrite of an earlier result.

Index reuse binds the verified result identities, normalized record contents and coverage gaps,
not only input fingerprints or finding counts. Changed same-count findings and changed upstream
coverage materialize different indexes/manifests; unchanged released inputs retain exact result
and index reuse. Bound result/native/diagnostic bytes are verified before reuse.

Pinned scanners run only on the inputs `appsec_review.tool_inputs` declares for them: BLint on
ELF, PE/.NET, COFF, Mach-O, and Android packages; cve-bin-tool on ELF (executables, shared and
relocatable objects), PE/.NET, COFF and Mach-O files, never on `ar` archives or sources; SpotBugs
on JVM classes and on archives that
contain `.class` members; osv-scanner on lockfiles and manifests it extracts offline (by file name,
`OSV_LOCKFILE_ECOSYSTEMS`); Syft and Grype on any produced artifact except media and asset files
(images, audio, video, fonts, 3D models, textures, game data), in which a package cataloger finds
nothing. That exclusion is a denylist of positively recognized formats rather than an allowlist,
because Syft also catalogs by file name and embedded content that classify as `unknown`. An artifact
outside a scanner's support is never launched and is counted per capability in
`not_applicable_inputs` as `SKIPPED_NA`, not as a gap; its row in that capability's
`scope_dispositions` also carries `format`, `input_disposition: SKIPPED_NA`,
`input_reason_code: INPUT_FORMAT_UNSUPPORTED`, and `input_reason`. A skipped artifact is never
evidence that it is clean. Syft and Grype also skip a verified installed npm package whose installer
record they scan, with reason code `INSTALLER_RECORD_COVERED` (see
[installed npm packages](#installed-npm-packages-one-scan-per-installer-record)).
Classification reads bounded member names: a jar holding only
`classes.dex` is `dex-archive` and a jar with no `.class` member is `jvm-resource-archive`, so
neither reaches SpotBugs (which would exit 1 with "No files to analyze could be opened"). Unix `ar`
archives (`.a` static libraries, Rust `.rlib`) are `ar-archive`: their members are listed from GNU,
BSD, and thin headers without extraction instead of being reported as corrupt.
Negative member sizes and BSD name lengths outside the declared member are rejected before reads
or cursor advancement; valid zero-byte members still advance by their header.

BLint 3.4.0 has no JSON stdout: with `--reports /scratch` it writes `findings.json` (only when there
are findings), `reviews.json`, and one `<name>-metadata.json` per binary it analyzed.
`appsec_review.blint_report` assembles those into `blint-report.json`; a supported binary with no
metadata report is a gap ("blint produced no per-binary analysis report"), never a clean result.
Before assembly, this job bounds the combined bytes of `findings.json` and `reviews.json` by
`parser_input_limit_bytes` and validates their containers and record identifiers. Error-shaped
reports and malformed records cannot disappear into an apparently empty assembled report.

The metadata report grows with the binary: a 212 MB DLL produced a 461 MB report and needed about
2.4 GB of memory. BLint therefore runs under `jobs.job_artifact_security_analysis.settings.blint_memory`
(default `4g`) and may write files up to 1 GiB. A metadata report over 128 MiB is not read: its
findings are kept and the artifact gets the gap "blint hardening properties were not read for
<name>", instead of a failure that stops the review.

osv-scanner 1.9.2 is invoked as `scan --experimental-offline --lockfile /target/<name>`: it selects
an extractor by file name and has no extractor for jars, wheels, Go/Rust binaries, objects, or
package metadata such as `PKG-INFO` or `composer.json` when handed the file. Only the lockfile's own
ecosystem from the verified OSV snapshot is bind-mounted read-only at
`/database/osv-scanner/<ecosystem>/all.zip`, because offline mode loads every mounted database
whole, and the container runs under `jobs.job_artifact_security_analysis.settings.osv_memory`
(default `3g`) instead of the uniform 1g scanner limit (npm's database alone is 368 MB of JSON). A
lockfile whose ecosystem the snapshot lacks is not launched and records the gap "offline OSV
snapshot lacks ecosystem <X>"; the same text replaces osv-scanner's exit-127 "could not find local
databases" report. Its exit-128 "No package sources found" report (an empty lockfile) is accepted as
`SKIPPED_NA`; ordinary exits 0 and 1 are accepted by the adapter (1 can report matches).
Other exits are gaps carrying the last bounded stderr line, as are
timeouts and truncation.

## Native report contracts and bounds

The adapters require native CVE-bin-tool arrays, Grype `matches`, Syft `artifacts`, OSV
`results`/`packages`/`vulnerabilities`, and a SpotBugs `BugCollection`. Finding records require their
native check/advisory identifier. Wrong roots, wrong collection types, malformed records and
reported analysis errors produce named parse gaps even when the process exits successfully.
Invalid JSON/XML bytes are a distinct parse failure. Empty collections are valid negative results
only in an otherwise valid report; severity and subject metadata retain their separate gap policy.

For file-output adapters the requested file is the report. If it is missing on an accepted exit,
the scan is `not_completed`: stdout and stderr are retained as diagnostics, not native evidence.
For example, [cve-bin-tool 3.4](https://github.com/ossf/cve-bin-tool/blob/v3.4/cve_bin_tool/output_engine/__init__.py)
writes JSON even for zero matches unless `--no-0-cve-report` is set. This adapter does not set it:
`[]` in `/scratch/output.json` is a valid zero-match report; `[]` on stdout is not. BLint still
assembles its report directory, and OSV's exit-128 "No package sources found" remains `SKIPPED_NA`.

For each invocation, timeout and retained diagnostic limits are the smaller of the central job
settings and the catalog limits. The original catalog, image identities and isolation policy do not
change. `parser_input_limit_bytes` (also capped by the 64 MiB adapter ceiling) supplies the existing
executor `file_size_limit_bytes` hook and bounds report reads before materialization. Diagnostic
reads use the effective stream limit. Blint's stopped native report set is checked against the
parser budget before its shared assembler reads it. Oversized/truncated input retains a bounded
prefix with incomplete native provenance and a named coverage gap, including an explicit gap for
an execution file-size-limit result. These are not completed zero-finding scans.

**Bounded local stream capture.** The shared executor drains stdout/stderr incrementally while
retaining only the configured `tool.output_bytes` prefix plus one overflow-detection byte per
stream. Published bytes stay within the prefix cap, with independent truncation flags and hashes.
This also applies under execution safety; timeout, cancellation and process-exit races retain
their explicit outcomes. File sinks, callers without a supplied byte budget and the separately
bounded native broker preserve their existing contracts. The offline repair is recorded in
[T-5251](../TODO.md#t-5251-bound-shared-subprocess-stream-capture-before-materialization);
it does not establish native/live validation.
Post-cancellation drain failures retain bounded diagnostics in the fatal exception and partial
receipt without certifying process cleanup or complete capture
([T-5262](../TODO.md#t-5262-retain-bounded-diagnostics-when-descendant-pipe-draining-fails)).

The protected `artifact_scanner_io` dataset owns scanner scratch, receipts, retained parser bytes
and diagnostics, plus the empty mount placeholders under each task's `target-inputs/<token>/` and
`installer-records/<token>/`. Original inputs remain owned by their accepted upstream datasets;
staging does not copy their payloads or create new vulnerability evidence.

## Installed npm packages: one scan per installer record

A verified installed npm package reaches this job as one supply-chain anchor row, its installed
`package.json` (see [installed npm dependencies](language-build.md)). Syft and Grype find nothing
in such an anchor: with a `file:` source Syft runs only its directory and file catalogers, and its
npm lock cataloger accepts only lockfile names such as `package-lock.json` outside every
`node_modules` directory. The install's own record, `<prefix>/node_modules/.package-lock.json`, has
the `package-lock.json` v3 format. Syft, Grype and osv-scanner therefore scan each record once
instead of each package it records (design:
[scanner launch reduction](../reviews/scanner-launch-reduction-design.md)).

**Staging.** A row whose `dependency_metadata` is exactly
`{"format": ".package-lock.json", "manager": "npm", "role": "installed-dependency-record"}` is
presented to Syft, Grype and osv-scanner as `package-lock.json` (`scanner_input` in
`jobs/job_artifact_security_analysis/scanners.py`, presentation
`appsec-review/npm-installed-record-as-package-lock/1`). The runner mounts the original record
read-only at `/target/package-lock.json` over an empty placeholder in the unit's
`installer-records/<token>/` scratch directory, outside every `node_modules` path. The record is
never copied or rewritten, and the scanner argv is unchanged. Only the Syft launch adds the
environment `SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true`. The presented name also drives the
declared format partition, so osv-scanner selects the record as an npm lockfile.

| Scanner | Launch per record | Expected coverage |
| --- | --- | --- |
| Syft | `file:/target/package-lock.json`, with dev dependencies included | Every non-`link` entry with a name, dev entries included. |
| Grype | `file:/target/package-lock.json` | Non-dev entries with a version. Grype 0.119.0 catalogs with its embedded Syft defaults, which drop npm dev entries, and has no switch for a `file:` source. The shortfall is a named gap (below). |
| osv-scanner | `--lockfile /target/package-lock.json`, only the npm offline database mounted | Every entry, dev included. A snapshot without npm gives the usual missing-ecosystem gap. |
| inventory | unchanged | Each anchor and the record, as rows. |

The expected coverage follows the pinned scanners' behavior. The integration test that launches
them on a staged record has been written but not yet run (see [tests](#installer-record-tests)).

**Skipped anchors.** Before its per-artifact loop, each Syft, Grype and osv-scanner unit collects
the covering records: record rows that the capability's lane admits and its declared format
partition supports, keyed by `(build_unit_id, workspace_path, sha256)`. In the Syft and Grype units,
after the lane gate and the format partition,
an anchor (`package_metadata.role` `installed-dependency-package` and `delivery_evidence.kind`
`npm-installed-record`) whose `build_unit_id` and `delivery_evidence` `workspace_path` and `sha256`
match a covering record is not launched. It is counted in `not_applicable_inputs` as `SKIPPED_NA`
with reason code `INSTALLER_RECORD_COVERED` and one reason per record:

`<capability> covers this package through one scan of installer record <record workspace_path> (sha256 <first 12 hex>)`

Its `scope_dispositions` row carries `format`, `input_disposition: SKIPPED_NA`,
`input_reason_code: INSTALLER_RECORD_COVERED`, `input_reason`, `input_covered_by` (the record's
`artifact_id`) and `input_evidence_ref` (`<record workspace_path>#<entry>`). A skipped anchor is
neither an observation nor a gap. An anchor with no covering record (record absent, outside the
lane, a different digest or build unit) is scanned as before. osv-scanner still skips anchors with
`INPUT_FORMAT_UNSUPPORTED`, and inventory still reads every anchor. Everything else is scanned per
file as before: retained native addons, shared libraries, symbol files and package archives under
a verified package, accepted `npm pack` members, root and workspace `package.json` files, project
lockfiles, and every per-file row of an unverified package or an unavailable record. A Go
`vendor/modules.txt` record and its module anchors (see vendored Go modules in
[language build](language-build.md)) have no scan-once presentation and are handled per row, and
neither have a Composer `vendor/composer/installed.json` record and its package anchors (see
installed Composer packages there). pnpm, Yarn and other ecosystems have no parsed installer
record.

**Gaps.** After a covering record's scan, the unit adds these gaps, prefixed with the record's
`artifact_id` like other scan gaps. `<record>` is the record's `workspace_path`; counts are of the
anchors matched to it:

- Grype, when at least one matched anchor has `dev: true`:
  `grype: <N> dev-only packages recorded by <record> are not vulnerability-matched by the pinned grype (npm dev entries excluded); osv-scanner scans the same record`.
- Syft, Grype or osv-scanner, when the scan has gaps and no parsed result (`scan_outcome`
  `not_completed`):
  `<capability>: installer record scan of <record> did not complete; <M> verified packages recorded there have no <capability> coverage`.
  The scan's own timeout, exit-status or missing-ecosystem gap is kept as well.
- Syft, when a parsed scan does not report `K` of the `A` anchors' `(name, version)` pairs in its
  `artifacts`:
  `syft: <K> of <A> verified packages recorded by <record> were not reported by the installer record scan`.

**Installer-record summary.** Each `analyze.<capability>` output, and each capability's summary in
the published `accepted-analysis.json` next to `not_applicable_inputs`, has `installer_records`: one
entry per covering record the unit scanned, sorted by `artifact_id`.

```json
{"artifact_id": "...", "workspace_path": "node_modules/.package-lock.json", "sha256": "...",
 "presentation": "appsec-review/npm-installed-record-as-package-lock/1",
 "anchors_covered": 38, "dev_anchors": 30, "scan_outcome": "completed", "anchors_reported": 38}
```

`anchors_covered` counts the anchors skipped with `INSTALLER_RECORD_COVERED`, so it is 0 for
osv-scanner. `dev_anchors` counts matched anchors with `dev: true`. `scan_outcome` is `completed`,
`completed_with_gaps` or `not_completed`. `anchors_reported` is present for Syft only. The list is
empty for the other capabilities, and the key is null for a Grype unit disabled by
`tools.disable_grype`. The coverage key `produced-artifact-security` and its partial/complete rule
are unchanged.

**Finding attribution.** In `index.observations`, a Grype or osv-scanner finding whose scanned
artifact is an installer record is matched by `(package_name, package_version)` against that
record's verified anchors.

- On a match, the finding payload gets `installed_package_attribution: "verified-anchor"` and
  `installed_packages`: at most 64 descriptors sorted by `canonical_identity`, each with
  `canonical_identity`, `artifact_id`, `workspace_path`, `install_path`, `evidence_ref`, `dev`,
  `dev_optional` and `scope_role`. Above 64, `installed_packages_truncated` holds the total number
  of matches. The observation also gets one `OBSERVED_AT` relation (confidence 1.0) to every
  matched anchor's artifact entity, besides its relation to the record. An anchor entity missing
  from the shard is added with text `produced artifact package-metadata`.
- Otherwise the payload gets `installed_package_attribution: "unverified-record-entry"` and no
  extra relation. This covers an entry whose installed package failed verification, a `link`
  entry, or a name the scanner normalized differently. The finding stays observed at the record.

Nothing is attributed to per-file rows of unverified packages, and a record result never counts as
their coverage. Syft scan summaries and other summary records get no anchor relations, and finding
identity keys are unchanged.

**Launch counts.** For each covering record, Syft and Grype launch once instead of once per
matched anchor, and osv-scanner launches once on a record it previously could not read. In the
unit regression fixture (69 rows, 38 verified anchors, one record and one production addon), Syft
and Grype each launch 30 times instead of 68, inventory 69, osv-scanner 1 instead of 0, and blint 1.
Without the record the same tree costs 978 Syft and 978 Grype launches.

### Installer-record tests

The unit tests are in `tests/test_artifact_security_analysis.py`,
`tests/test_node_dependency_output_filtering.py` (the launch-count regression) and
`tests/test_tool_input_support.py`. The integration and acceptance tests are manual and run only at
the user's request:

- `tests/integration/test_installer_record_scans.py` launches the pinned Syft, Grype and
  osv-scanner images on the staged record of the dependency fixture. It also checks that Syft
  reports nothing for the unstaged `node_modules/.package-lock.json`. It skips, naming what is
  missing, without Docker, the cataloged `tool-syft`, `tool-grype` and `tool-osv-scanner` images,
  or verified grype and osv feed snapshots with npm data:

  ```bash
  python -m pytest -p no:cacheprovider tests/integration/test_installer_record_scans.py \
      --basetemp=test/tmp/installer-record-scans
  ```

- `tests/acceptance/test_dependency_output_bounds.py` reads a completed run. Its installer-record
  checks skip a run whose artifact-security publication predates `installer_records`:

  ```bash
  APPSEC_ACCEPTANCE_RUN_ROOT=runs/<run-id> python -m pytest \
      tests/acceptance/test_dependency_output_bounds.py --basetemp=test/tmp/dof-acceptance
  ```

## Units, recovery, and invalidation

Dagster exposes independent inventory, native, JVM, package, WebAssembly, SpotBugs, BLint, Syft,
Grype, OSV and cve-bin-tool capability units. Below that graph, each artifact/capability pair has an
input-cache fingerprint covering:

- accepted artifact hash and detected format;
- producer/build identity and accepted language-build handoff;
- scanner, image, rules, parser, normalizer, and schema identities;
- for a Syft, Grype or osv-scanner scan of an installer record only, the `scanner_input`
  presentation (presented name, presentation identity and environment), so every other
  fingerprint is unchanged;
- the required upstream build-index manifest; and
- analysis limits from central configuration.

The repository default sets `[tools].disable_grype = true`. In that state the Grype unit does not
resolve an image, database, or runner and publishes `NOT_APPLICABLE` with a
`CONFIGURED_DISABLED` coverage gap. Set the typed Boolean to `false` to restore the ordinary
hash-verified scanner contract; this does not affect successful sibling evidence.

An interrupted attempt can reuse only shards whose fingerprints and raw artifact hashes still
match. Changing one artifact or scanner identity invalidates its dependent shards without forcing
unrelated siblings to rerun. Scanner failure is isolated to that artifact/capability pair; successful
siblings can remain publishable with the failure represented as a gap, unless the active
execution-safety policy stops execution before that fallback publishes. Upstream identity changes are not
recoverable scanner failures and stop the job.

Use `appsec-review plan-resume --run-id <id> --target <path>` before a consequential resume. Do not
delete locks, edit pointers, or modify accepted files to force reuse.
The [canonical job page](job_artifact_security_analysis.md) links current generated declarations
and distinguishes scan-summary counts from individual scanner finding records.

## Evidence and retrieval

For every attempted scan, stdout and stderr are retained under the immutable application attempt
with SHA-256, source byte count, capture limit, truncation state, optional tail identity, exit status,
timeout, duration, artifact identity, tool/image/rule identity, and attempt identity. Retrieval stores
only bounded sanitized observation records. The accepted observations manifest verifies the new
SQLite shard and the upstream artifact-index manifest, and retains the upstream index entries alongside
its observations. Standalone retrieval therefore keeps the artifact inventory, including distinct
target paths with identical bytes, available after security analysis. Observations resolve back to
exact run-owned raw artifacts without inventing source-line locations for binary inputs.

The [interchange upgrade](../architecture/job-interchange.md) adds common observation metadata
and native-result references to this scanner lane. The implementation keeps
`appsec-review/artifact-security-record/2` and `appsec-review/artifact-security-observation/1`,
with additive common/provenance metadata. Finding normalization is
`appsec-review/artifact-security-findings/6` (native selectors, unrated builtin candidates and
preserved reported severity);
a finding-normalizer-only change rebuilds the observations shard but keeps scan checkpoints reusable.
The native-report contracts, bounded readers, resource/format corrections and builtin risk producer
use parser identity `appsec-review/artifact-security-parsers/6+<policy-identity>`, invalidating older
scan checkpoints. Normalization uses `appsec-review/artifact-security-normalizer/3` for
content-bound immutable execution results.
Keep original scanner result identity, parser, retained byte count/hash, selector, and completeness
alongside domain-specific artifact/package fields. A synthesized BLint report or partitioned result
must not replace the original report/invocation provenance. Distinct selectors/invocations remain
visible even when identical references coalesce or file bytes are stored once.
Only safe metadata enters indexes; retained scanner bodies remain protected run artifacts.
Missing provenance or bounded/truncated capture is a named gap, not a clean artifact verdict.

`SKIPPED_NA` scans retain their result/native/execution artifact closure even though they emit no
finding observations. Missing verified execution evidence is an explicit provenance gap.
Normalized Syft and BLint scan summaries retain counts rather than embedding full artifact/review
lists; Grype finding payloads keep compact package/advisory fields and a native match selector.
These bounded projections do not discard the retained native report or replace its provenance.
SpotBugs preserves native priority in common severity metadata, and bytecode findings remain
`source_sast` observations rather than inventory or confirmed findings.

Parser-input retention is separate from diagnostic head/tail capture. The typed setting
`jobs.job_artifact_security_analysis.settings.parser_input_limit_bytes` defaults to 67,108,864
bytes and must be positive. Retain the full native input within that bound so the parser and result
selector refer to the same bytes; `stream_limit_bytes` bounds diagnostic streams instead.
Exceeding the parser-input bound requires explicit partial coverage/truncation rather than parsing
an unrecorded complete report while citing a truncated diagnostic copy.
Diagnostic stdout/stderr truncation is independently reported as a coverage gap even when a
separate parser-input report is complete. Empty scanner JSON fails parsing rather than becoming
an empty successful observation.

Built-in parsers provide bounded inventory and structural metadata. Tool-dependent coverage is
explicit: unavailable BLint, Syft, Grype, OSV, native-symbol/hardening, JVM bytecode, or full WASM
policy tooling is recorded as a gap, never as a clean result. Tool output is evidence only and is not
an adjudicated finding.

For live acceptance, follow `deploy/dagster/README.md`, build the pinned scanner images, start a fresh
Dagster run against an applicable target, and retain its new verification receipt. Historical,
canceled, partial, fake-executor, or stale runs do not establish acceptance.


## Tuning and whole-job recovery: `job_artifact_security_analysis`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.blint_memory` | `"4g"` | execution | 512m..64g; positive integer m/g |
| `settings.diagnostic_tail_bytes` | `32768` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.osv_memory` | `"3g"` | execution | 512m..64g; positive integer m/g |
| `settings.parser_input_limit_bytes` | `67108864` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.stream_limit_bytes` | `8388608` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.timeout_seconds` | `600` | execution | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_artifact_security_analysis/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.archive_member_limit` | Archive member/size/ratio/depth admission is the decompression-bomb safety boundary, not an ordinary analysis timeout. |
| `settings.archive_expanded_bytes` | Archive member/size/ratio/depth admission is the decompression-bomb safety boundary, not an ordinary analysis timeout. |
| `settings.archive_member_bytes` | Archive member/size/ratio/depth admission is the decompression-bomb safety boundary, not an ordinary analysis timeout. |
| `settings.archive_ratio_limit` | Archive member/size/ratio/depth admission is the decompression-bomb safety boundary, not an ordinary analysis timeout. |
| `settings.archive_depth_limit` | Archive member/size/ratio/depth admission is the decompression-bomb safety boundary, not an ordinary analysis timeout. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.analyze.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.index.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.acceptance.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
