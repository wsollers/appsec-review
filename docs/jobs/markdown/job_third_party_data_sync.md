---
title: "job_third_party_data_sync — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_third_party_data_sync"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# job_third_party_data_sync — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Maintenance — Offline Feed Sync | **Dispatch:** `maintenance` | **Target Access:** `none` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_third_party_data_sync.md`](../../operations/job_third_party_data_sync.md) | **PDF Edition:** [`job_third_party_data_sync.pdf`](../pdf/job_third_party_data_sync.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_third_party_data_sync` (`third_party_data_sync`) |
| **Stage / Subsystem** | Maintenance (Offline Feed Sync) / `scanners and evidence collection` |
| **Execution Mode** | Feed/Net |
| **Steps / Tasks** | 7 steps / 21 tasks (max workers: `3`) |
| **Accepted Inputs** | 0 artifacts (0 required, 0 optional) from 0 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 0 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | Root (none) |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Which verified external vulnerability and classification snapshots are available for later
review consumers? This standalone maintenance job refreshes bounded feeds and derived
databases, retaining exact source/tool identities and immutable publications. It refuses to
interpret a CVE match, KEV listing, EPSS score or MITRE classification as evidence that any
particular target is affected, reachable or exploitable.

**OWASP crosswalk release input.** The MITRE sync snapshot supplies the pinned CWE, CAPEC
and Enterprise ATT&CK source files used by the [crosswalk preparation command](../../architecture/owasp-control-workbench.md#control-to-failure-mode-reference).
Refreshing the feed does not change the published crosswalk. The release maintainer selects
a matching snapshot and verifies the projection; neither this job nor MITRE authors the
ASVS-to-failure-mode judgments. The [diagram](../../assets/control-crosswalk.svg) separates those
judgments from the upstream references.

---

## 1. Macro Architecture & Trust Boundaries

```mermaid
flowchart LR
  classDef up fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A
  classDef core fill:#0F172A,stroke:#0F766E,stroke-width:2px,color:#FFFFFF
  classDef iface fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef down fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  subgraph UP["Entry Boundary"]
    UP0["Entry Trigger<br/>target_access=none<br/>dispatch=maintenance"]:::up
  end

  subgraph JOB["job_third_party_data_sync (7 steps · 21 tasks)"]
    ENGINE["job_third_party_data_sync<br/>Mode: Feed/Net<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Terminal Output Surface"]
    DN0["Run Store / Operator Deliverables<br/>(no downstream DAG consumer)"]:::seal
  end
  UP0 --> ENGINE
  SEAL --> DN0
```

---

## 2. Intra-Job Execution & Parallelism DAG

Ordered topologically from declared `task.dependencies` (Kahn wave sort). Tasks within the same wave execute concurrently up to configured pool/worker limits.

```mermaid
flowchart LR
  classDef DET fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef CONTAINER fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef LLM fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef FEED fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0F172A
  classDef INDEX fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef SEAL fill:#F0FDF4,stroke:#15803D,stroke-width:1.6px,color:#0F172A

  subgraph S_epss_sync["Step: epss_sync"]
    T0["fetch<br/>[FEED] W0 · 1w · application"]:::FEED
    T1["normalize<br/>[FEED] W1 · 1w · application"]:::FEED
    T2["publish<br/>[FEED] W2 · 1w · application"]:::FEED
  end
  subgraph S_grype_db_sync["Step: grype_db_sync"]
    T3["fetch<br/>[FEED] W0 · 1w · application"]:::FEED
    T4["import<br/>[FEED] W1 · 1w · application"]:::FEED
    T5["publish<br/>[FEED] W2 · 1w · application"]:::FEED
  end
  subgraph S_kev_sync["Step: kev_sync"]
    T6["fetch<br/>[FEED] W0 · 1w · application"]:::FEED
    T7["normalize<br/>[FEED] W1 · 1w · application"]:::FEED
    T8["publish<br/>[FEED] W2 · 1w · application"]:::FEED
  end
  subgraph S_mitre_sync["Step: mitre_sync"]
    T9["fetch<br/>[FEED] W0 · 1w · application"]:::FEED
    T10["normalize<br/>[FEED] W1 · 1w · application"]:::FEED
    T11["publish<br/>[FEED] W2 · 1w · application"]:::FEED
  end
  subgraph S_nvd_sync["Step: nvd_sync"]
    T12["fetch<br/>[FEED] W0 · 1w · application"]:::FEED
    T13["process<br/>[FEED] W1 · 1w · application"]:::FEED
    T14["publish<br/>[FEED] W2 · 1w · application"]:::FEED
  end
  subgraph S_osv_sync["Step: osv_sync"]
    T15["fetch<br/>[FEED] W0 · 1w · application"]:::FEED
    T16["index<br/>[FEED] W1 · 1w · application"]:::FEED
    T17["publish<br/>[FEED] W2 · 1w · application"]:::FEED
  end
  subgraph S_cve_bin_tool_db_build["Step: cve_bin_tool_db_build"]
    T18["resolve_nvd_snapshot<br/>[FEED] W3 · 1w · application"]:::FEED
    T19["build<br/>[FEED] W4 · 1w · application"]:::FEED
    T20["publish<br/>[FEED] W5 · 1w · application"]:::FEED
  end
  T18 --> T19
  T19 --> T20
  T14 --> T18
  T0 --> T1
  T1 --> T2
  T3 --> T4
  T4 --> T5
  T6 --> T7
  T7 --> T8
  T9 --> T10
  T10 --> T11
  T12 --> T13
  T13 --> T14
  T15 --> T16
  T16 --> T17
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: nvd_sync"]:::step
  DS0["feed_sync_work<br/>appsec-review/job-result/third-party-data-sync/1<br/>(protected)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `epss_sync` (3 tasks)

1. Fetch the configured HTTPS gzip source within its allowlist and compressed-byte bound;
   verify an optional source pin.
2. Bound decompression; require model/date metadata, the exact CSV header, unique valid CVE
   IDs, finite probabilities/percentiles within range and a nonempty bounded record set.
3. Write sorted rows to `index/epss.sqlite`; check integrity and publish source bytes,
   score date, model version and record count.
4. Verify the snapshot and publish global metadata. The population-level score is not a
   measurement of this target's risk.

Every unit validates its expected result schema. On completion, the job writes `FEED_SYNC_WORK`
(`out/feed_sync_work/third-party-data-sync.json`,
`appsec-review/job-result/third-party-data-sync/1`) inside
`jobs/job_third_party_data_sync/default/attempt_<NNNN>/out/`, seals `attempt_<NNNN>` read-only
(`chmod a-w`), writes compact `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus
`gaps.jsonl` (`appsec-review/producer-gap/1`), and atomically flips `current -> attempt_<NNNN>`.
Shared snapshot publication is per feed, not one transaction across all branches; successful
earlier feed snapshots are not rolled back when another branch fails.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `epss_sync.fetch` | **FEED** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L222`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L222) |
| W1 | `epss_sync.normalize` | **FEED** | `1` / `application` | `epss_sync.fetch` | In-process / undeclared (`T-147`) · [`job.py#L225`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L225) |
| W2 | `epss_sync.publish` | **FEED** | `1` / `application` | `epss_sync.normalize` | In-process / undeclared (`T-147`) · [`job.py#L228`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L228) |

### Step 2: `grype_db_sync` (3 tasks)

1. Fetch the active database listing; validate schema, freshness, safe archive location and
   checksum. Fetch only the bounded archive selected by that listing.
2. Enforce compressed/uncompressed/member/window bounds and extract only the expected raw
   database, rejecting unsafe, duplicate, unexpected or incomplete members.
3. In `import`, pin one resolved `tool-grype` image for version, database import and status
   invocations. Require its executable/catalog version, imported schema/build time, valid
   status, cache path and closed cache contents to agree with the listing.
4. Rehash imported files and validate again before publishing the database, import metadata,
   listing and tool-validation records. Verify the snapshot, require publication and verified
   IDs to match, then publish global metadata.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `grype_db_sync.fetch` | **FEED** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L244`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L244) |
| W1 | `grype_db_sync.import` | **FEED** | `1` / `application` | `grype_db_sync.fetch` | In-process / undeclared (`T-147`) · [`job.py#L248`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L248) |
| W2 | `grype_db_sync.publish` | **FEED** | `1` / `application` | `grype_db_sync.import` | In-process / undeclared (`T-147`) · [`job.py#L258`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L258) |

### Step 3: `kev_sync` (3 tasks)

1. Fetch the configured HTTPS catalog from its host allowlist under the source-byte bound;
   verify an optional source hash pin.
2. Require catalog version, release date and vulnerability array; validate declared count,
   unique CVE IDs, dates and the record bound.
3. Normalize sorted records into `index/kev.sqlite`, check SQLite integrity and publish the
   source JSON with its version/count metadata.
4. Verify the snapshot and publish global metadata. Known exploitation somewhere is reference
   context, not a target-specific exploitability result.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `kev_sync.fetch` | **FEED** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L222`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L222) |
| W1 | `kev_sync.normalize` | **FEED** | `1` / `application` | `kev_sync.fetch` | In-process / undeclared (`T-147`) · [`job.py#L225`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L225) |
| W2 | `kev_sync.publish` | **FEED** | `1` / `application` | `kev_sync.normalize` | In-process / undeclared (`T-147`) · [`job.py#L228`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L228) |

### Step 4: `mitre_sync` (3 tasks)

1. Fetch the configured, hash-pinned source selections. Reject missing required selections,
   invalid source definitions, hash mismatches and source-byte violations.
2. Normalize ATT&CK/CAPEC STIX bundles and CWE XML into keyed entries. Bound archive/XML
   expansion, reject DTD/entity declarations throughout the XML document in supported encodings,
   and require the namespaced CWE catalog root and exact nonempty configured version.
3. Retain bounded CWE consequence scopes/impacts and count truncated weaknesses explicitly;
   including character truncation; enforce total-record bounds and SQLite integrity.
4. Publish source bytes, normalized `index/mitre.sqlite`, counts and consequence-truncation
   metadata; verify the snapshot and publish its global feed identity.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `mitre_sync.fetch` | **FEED** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L201`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L201) |
| W1 | `mitre_sync.normalize` | **FEED** | `1` / `application` | `mitre_sync.fetch` | In-process / undeclared (`T-147`) · [`job.py#L204`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L204) |
| W2 | `mitre_sync.publish` | **FEED** | `1` / `application` | `mitre_sync.normalize` | In-process / undeclared (`T-147`) · [`job.py#L207`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L207) |

### Step 5: `nvd_sync` (3 tasks)

1. Acquire the NVD writer lock and select the existing current snapshot, if any. Bootstrap
   official yearly feeds when no extendable parent exists; otherwise fetch bounded
   last-modified windows and pages from the parent's cursor.
2. For bootstrap, fetch fresh `.meta` identities and reuse a yearly download only after
   rechecking compressed/uncompressed sizes and hash. Transport retries are bounded and
   identity-aware; protocol/integrity errors fail instead of publishing partial bytes.
   Retain the oldest verified metadata date as the cursor, so subsequent API windows cannot
   skip the interval before download time. Parse the entire yearly envelope and require exact,
   stable API pagination counts with no within-window duplicates.
   Enforce the configured 512 MiB default expanded-byte ceiling before transport and during
   gzip reads; dishonest size metadata cannot force a complete unbounded expansion.
3. Parse raw CVEs into metadata layers, reject invalid/duplicate identities and construct
   `index/nvd.sqlite` from the parent index or replayable metadata chain plus new layers.
4. Publish the immutable snapshot and advance its pointer only after verification. In
   `process`, verify chain, manifests, blobs and index and require the snapshot still equals
   `fetch`'s selected result.
5. Publish global NVD feed metadata with the verified identity; a changed current snapshot
   between stages is a failure, not a newer snapshot silently substituted.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `nvd_sync.fetch` | **FEED** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L125`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L125) |
| W1 | `nvd_sync.process` | **FEED** | `1` / `application` | `nvd_sync.fetch` | In-process / undeclared (`T-147`) · [`job.py#L130`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L130) |
| W2 | `nvd_sync.publish` | **FEED** | `1` / `application` | `nvd_sync.process` | In-process / undeclared (`T-147`) · [`job.py#L138`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L138) |

### Step 6: `osv_sync` (3 tasks)

1. Fetch each explicitly configured ecosystem archive from the fixed allowed HTTPS source
   under archive-byte and transport bounds.
2. In `index`, reject unsafe archive names and expansion/record bounds. Parse advisory IDs;
   store a multi-ecosystem advisory once at its newest validated `modified` revision, replacing
   raw data, withdrawal, aliases and package associations together. Ambiguous equal-time
   revisions fail rather than selecting by archive order.
3. Build advisory, package and alias tables and retain the set of whole ecosystems fetched.
   Package rows mentioning another ecosystem do not prove that ecosystem's complete coverage.
4. Check SQLite integrity; publish source archives and `index/osv.sqlite` as one snapshot,
   verify the returned immutable publication pointer and write matching global feed metadata.
   Scanners resolve the publisher root from their run's frozen settings.
   Before publication and scanner consumption, compare bounded raw ZIP records against the
   selected index revisions and ecosystem membership. Divergence is the named
   `OSV_SCANNER_REVISION_CONFLICT` gap, not a rewritten raw archive or stale scanner input.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `osv_sync.fetch` | **FEED** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L184`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L184) |
| W1 | `osv_sync.index` | **FEED** | `1` / `application` | `osv_sync.fetch` | In-process / undeclared (`T-147`) · [`job.py#L187`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L187) |
| W2 | `osv_sync.publish` | **FEED** | `1` / `application` | `osv_sync.index` | In-process / undeclared (`T-147`) · [`job.py#L190`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L190) |

### Step 7: `cve_bin_tool_db_build` (3 tasks)

1. Resolve the exact NVD snapshot from `nvd_sync.publish`; require current pointer and manifest
   hash to match. Verify the acyclic parent chain and raw layers in oldest-first replay order.
2. Bound, copy and rehash those layers into build input. Account compressed and expanded bytes
   separately against the 512 MiB per-layer and 4 GiB cumulative default ceilings. Check declarations
   before copying and actual remaining+1 reads before builder launch. Oversize is a named failed
   coverage gap preserving the previous snapshot, even for a legitimate large historical replay.
   Pass the same frozen bounds through private `limits.json` to the baked builder script;
   updating that script requires an operator tooling-image rebuild, not just source reload.
   The user-approved cumulative increase changes the frozen limits, not the baked script;
   previous runs retain their original budgets. It does not demonstrate a real full-feed replay
   or close the earlier reader rollout gap [T-5263](../../TODO.md).
   Use the configured builder/tool
   image and record its observed identity; this database build does not download NVD again.
3. The Docker path can build an unpinned missing builder image, but an explicit missing or
   mismatched image pin refuses that fallback. Run database construction without network and
   enforce configured build/run timeouts. [Signing](../../operations/signing.md) remains the launch-policy authority.
4. Require the configured tool version, NVD-only nonempty CVE rows, matching build counts and
   successful SQLite checks for both databases.
5. Publish `cve.db`, `version_map.db` and `build.json`, verify their snapshot against this
   execution's NVD identity, and write global feed metadata.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `cve_bin_tool_db_build.resolve_nvd_snapshot` | **FEED** | `1` / `application` | `nvd_sync.publish` | In-process / undeclared (`T-147`) · [`job.py#L272`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L272) |
| W4 | `cve_bin_tool_db_build.build` | **FEED** | `1` / `application` | `cve_bin_tool_db_build.resolve_nvd_snapshot` | In-process / undeclared (`T-147`) · [`job.py#L276`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L276) |
| W5 | `cve_bin_tool_db_build.publish` | **FEED** | `1` / `application` | `cve_bin_tool_db_build.build` | In-process / undeclared (`T-147`) · [`job.py#L280`](../../../src/appsec_review/jobs/job_third_party_data_sync/job.py#L280) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

_No upstream job artifact inputs declared (root / boundary entry job)._

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `feed_sync_work` | `nvd_sync` | `appsec-review/job-result/third-party-data-sync/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

_No job-specific `[jobs.<id>.settings]` keys declared beyond global defaults._

### Epistemic Gaps & Fail Gates

This strict-gap job does not manufacture successful `producer-gap/1` feed results. Failures
are exceptions with failed task receipts and dependent work blocked; a failed `attempt_<NNNN>`
does not advance `current`. Runtime diagnostics record failed/blocked tasks in `status.json` and
`gaps.jsonl` using `producer_failed`/`producer_blocked` with `retryable=True`. That runtime
classification is not a promise that an unchanged integrity error will heal, nor a feed-specific
advisory.

| Boundary | Failure conditions |
| --- | --- |
| Configuration/transport | Unsafe roots, invalid selection/settings, disallowed URL, timeout/HTTP failure, download size/length mismatch, exhausted bounded NVD transport retries. |
| NVD | Invalid metadata/hash/size/CVE, duplicate yearly IDs, malformed or discontinuous pagination, clock before cursor, changed parent/current identity, cyclic/damaged chain, or blob/index failure. |
| OSV/MITRE | Unsafe archive or expansion/record bounds, invalid advisory/STIX/XML, pin/version mismatch, prohibited XML declarations, or SQLite integrity failure. |
| Grype | Stale/future/unsupported listing, checksum mismatch, unsafe or truncated archive, import/tool/status/cache mismatch, changed bytes, or publication identity. |
| cve-bin-tool | Changed bound NVD selection/layers, unavailable/mismatched image, builder timeout/failure, wrong tool/source/count, or invalid/empty databases. |
| KEV/EPSS | Invalid version/date/header/IDs, duplicate records, count or byte bound, invalid probabilities, unreadable compressed data, empty EPSS scores, or SQLite integrity failure. |
| Publication | Unsafe/missing/changed payload, manifest collision, missing provenance, writer contention, or metadata/publication failure. |

MITRE consequence truncation is retained as `consequence_truncated_weaknesses`, not emitted
as a canonical gap record. Feed limitations and configured ecosystem/source subsets are
coverage facts, not claims that unselected references do not exist. During a walk, inspect
those counts as well as `status.json` and `gaps.jsonl`; no understood limitation is automatically
on the expected-gaps list. See [job interchange](../../architecture/job-interchange.md).

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Confirm maintenance dispatch has `Job.consumes = ()` (no target or semantic
   upstream inputs). Match frozen source selections/pins, tool identities, raw download hashes, and
   NVD parent selection to `attempt_<NNNN>`; cve-bin-tool must bind this execution's NVD
   publication.
2. **B. Independent comparison:** Independently count unique source CVEs/advisories/entries
   and compare normalized database counts, distinguishing NVD changed-layer counts from
   total indexed CVEs. Compare KEV declared count, EPSS date/model, OSV whole-ecosystem
   coverage, MITRE per-source/truncation counts, and Grype raw version/status records.
   Rehash sampled manifest payloads and compare derived NVD database counts with builder records.
3. **C. Gaps:** Read `status.json` and `gaps.jsonl` on rejected or completed attempts and inspect
   each branch's publication identity. A prior usable snapshot is not a successful failed refresh.
   Record unselected-source and truncation costs; stop on unexpected causes rather than accepting
   tooling/integrity failure as clean coverage.
4. **D. Baseline:** Record the approved corpus namespace and saved standalone snapshot/count
   baseline, including all feed manifest hashes, NVD chain, and cve-bin-tool binding. This
   maintenance job is outside the review graph: do not claim `stepwise.py accept` accepted a
   review stage merely because feed pointers advanced. The walk must name its baseline
   admission procedure before asserting all four checks are satisfied.

### Resume & Invalidation

The maintenance contract is target-independent (`none`) and `always_execute=True`: each dispatch
executes in a fresh `jobs/job_third_party_data_sync/default/attempt_<NNNN>/out/` directory, seals
it read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>` rather than reusing a
target-review output or salvaging failed-stage unit state. Running
`--restart-from-job job_third_party_data_sync` unlinks `current` on `job_third_party_data_sync`
while preserving historical `attempt_<NNNN>` forensics. Feed-level artifact verification is
narrower: NVD reuses verified yearly downloads only against fresh upstream metadata or extends a
verified parent cursor/index/metadata chain (never unverified or corrupt bytes), and other feed
snapshots are content-addressed from manifest/source/index identities after full verification.

Shared producer provenance binds configuration, publisher release, manifest inputs, and the
producing attempt; consuming jobs pin exact feed snapshots rather than following later pointer
movement, with cve-bin-tool binding NVD snapshot/manifest and tool identity and Grype binding
validated tool/version/schema/build identity and freshness. See
[immutable publication provenance](../../operations/third-party-data-sync.md#immutable-publication-provenance),
[jobs and runtime](../../architecture/jobs-and-runtime.md), [recovery and repair](../../operations/recovery-repair.md),
[job-local operational tuning](../../operations/job-tuning.md), and
[third-party-data-sync](../../operations/third-party-data-sync.md#tuning-and-whole-job-recovery-job_third_party_data_sync).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_third_party_data_sync/test_feed_transport.py`<br>`tests/integration/job_third_party_data_sync/test_failure_receipts.py`<br>`tests/integration/job_third_party_data_sync/test_publication_filesystem.py`<br>`tests/integration/job_third_party_data_sync/test_reference_transport.py`<br>`tests/integration/job_third_party_data_sync/test_nvd_transport.py`<br>`tests/integration/job_third_party_data_sync/test_fixture_provenance.py`<br>`tests/integration/job_third_party_data_sync/test_grype_container.py`<br>`tests/integration/job_third_party_data_sync/test_cve_builder.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_third_party_data_sync/test_contract.py`<br>`tests/unit/job_third_party_data_sync/test_job_graph.py`<br>`tests/unit/job_third_party_data_sync/test_publication.py`<br>`tests/unit/job_third_party_data_sync/test_cve_bin_tool_database.py`<br>`tests/unit/job_third_party_data_sync/test_osv_feed.py`<br>`tests/unit/job_third_party_data_sync/test_nvd_sync_job.py`<br>`tests/unit/job_third_party_data_sync/test_nvd_http.py`<br>`tests/unit/job_third_party_data_sync/test_reference_feed_sync.py`<br>`tests/unit/job_third_party_data_sync/test_sync_closure.py`<br>`tests/unit/job_third_party_data_sync/test_sync_limits.py`<br>`tests/unit/job_third_party_data_sync/test_osv_scanner_consistency.py`<br>`tests/unit/job_third_party_data_sync/test_grype_db_sync.py` |
