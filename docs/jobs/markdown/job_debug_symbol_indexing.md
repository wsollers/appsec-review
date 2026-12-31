---
title: "job_debug_symbol_indexing — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_debug_symbol_indexing"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_debug_symbol_indexing — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_debug_symbol_indexing.md`](../../operations/job_debug_symbol_indexing.md) | **PDF Edition:** [`job_debug_symbol_indexing.pdf`](../pdf/job_debug_symbol_indexing.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_debug_symbol_indexing` (`debug_symbol_indexing`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `code intelligence` |
| **Execution Mode** | Container + Deterministic |
| **Steps / Tasks** | 3 steps / 4 tasks (max workers: `2`) |
| **Accepted Inputs** | 10 artifacts (6 required, 4 optional) from 3 upstream producer(s) |
| **Published Datasets** | 6 datasets (1 indexed, 5 artifact-only) |
| **Downstream Consumers** | 11 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `debug_symbols` / `coverage`, `query_dataset_inventory`, `query_debug_symbols` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_artifact_indexing` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

`job_debug_symbol_indexing` turns accepted native binary/debug artifacts into bounded,
build-bound symbols, layouts, inline frames and source relationships. It answers which debug
facts the selected compiler lane can establish, and where that evidence is unavailable. It
does not rebuild or execute the target, fetch symbols, treat a filename as pairing evidence,
or turn an unverified debug source path into a source citation. Symbols and coverage are not
vulnerability judgments.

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

  subgraph UP["Upstream Producers (sealed current/out/)"]
    UP0["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP1["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP2["job_target_catalog<br/>1 artifacts (1 req / 0 opt)<br/>source_files"]:::up
  end

  subgraph JOB["job_debug_symbol_indexing (3 steps · 4 tasks)"]
    ENGINE["job_debug_symbol_indexing<br/>Mode: Container + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>6 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN2["job_independent_review_club<br/>3 artifact(s)"]:::down
    DN3["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN4["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN5["job_poc_generation<br/>2 artifact(s)"]:::down
    DN6["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN7["job_review_data_indexing<br/>6 artifact(s)"]:::down
    DN8["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN9["job_security_tagging<br/>6 artifact(s)"]:::down
    DN10["job_source_only_judgment<br/>2 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
  SEAL --> DN6
  SEAL --> DN7
  SEAL --> DN8
  SEAL --> DN9
  SEAL --> DN10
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

  subgraph S_decide["Step: decide"]
    T0["target<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_extract["Step: extract"]
    T1["clang_dwarf<br/>[CONTAINER] W1 · 1w · application"]:::CONTAINER
    T2["msvc_pdb<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T3["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
  T1 --> T3
  T2 --> T3
  T0 --> T1
  T0 --> T2
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: acceptance"]:::step
  PS1["Step: decide"]:::step
  PS2["Step: extract"]:::step
  DS0["debug_symbol_summary<br/>appsec-review/debug-symbol-indexing/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["normalized_symbols<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS1
  MCP2["MCP: query_debug_symbols"]:::mcp
  DS1 --> MCP2
  DS2["raw_artifact_refs<br/>appsec-review/debug-symbol-inputs/1<br/>(protected)"]:::art
  PS2 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["reader_executions<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS2 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  DS4["symbol_coverage<br/>appsec-review/debug-symbol-coverage/1<br/>(artifact_only)"]:::art
  PS2 --> DS4
  DS4 --> MCP0
  DS4 --> MCP2
  DS5["target_decision<br/>appsec-review/debug-symbol-decision/2<br/>(artifact_only)"]:::art
  PS1 --> DS5
  DS5 --> MCP0
  DS5 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `decide` (1 task)

1. `target`: resolve `artifact_catalog` (`job_artifact_indexing`) and optional
   `language_build_receipts` via `Job.consumes` (`ctx.inputs(...)`,
   `ctx.sqlite_inputs(...)`, `ctx.read_json_inputs(...)`) from `jobs/<upstream>/*/current/out/`,
   verifying run, snapshot, and artifact identities. Bind each accepted `build_outcome="built"`
   artifact to its recorded build image, including provenance-gapped receipts; never recover
   `rejected_artifacts`.
2. Enumerate bounded native candidates, counting debug companions against the AAA-scale
   `max_artifacts` budget (`50,000` default, configurable up to `1,000,000`, with
   `reader.max_records = 1000000` under [T-5275](../../TODO.md)). Record `max_artifacts` or
   `accepted_artifacts_unavailable` as needed; a corrupt identity fails execution.
3. Freeze `compiler_target`, the single selected lane, settings, reader identity, input hashes
   and production execution plan in `decision.json` under `out/target_decision/`. Both the
   declaration and readers use `appsec-review/debug-symbol-decision/2`; this is routing metadata,
   not another symbol index.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `decide.target` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L2430`](../../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py#L2430) |

### Step 2: `extract` (2 tasks)

[Windows build receipts](../../operations/windows-msvc-build.md) supply candidate bytes; the symbol lane
still verifies the PE/PDB association. Neither a successful compile nor a shared basename
establishes the match.

1. `clang_dwarf` and `msvc_pdb`: each re-reads and verifies the frozen decision. The unselected
   lane returns domain status `SKIPPED` and terminal status `SKIPPED_NA`, with no index.
2. The selected lane probes bounded accepted inputs, verifies their hashes and pairs binary/debug
   content by the appropriate ELF or PE/PDB identity. No basename-only association is accepted.
   Deliverables come before object files and larger files before smaller ones. An object file already
   linked into an indexed deliverable is not read again.
3. Run the offline reader through the receipt-bound container exporter. The accepted build
   image is tried first when compatible. For MSVC the job records the Windows producer
   separately and selects the pinned Linux reader directly. An unavailable/incompatible image or missing reader
   permits the declared compatibility fallback. Parser, timeout, bound and identity failures
   do not select another lane. For PDBs, `reader.max_records_total` is shared between the matching
   image and PDB pairs, and a PDB whose share exceeds `max_records` is indexed in batches
   ([large PDB](../../operations/debug-symbol-indexing.md#reading-a-pdb)).
4. Normalize approved records. Bind source locations only to checksum-verified accepted source
   bytes from the declared `job_target_catalog/source_files` SQLite `Artifact`
   (`jobs/job_target_catalog/*/current/out/source_files/`), including verified generated-source
   backing when present. Retain unresolved mappings as coverage reasons rather than trusting
   recorded paths. Compiler path rewrites recorded in the accepted native compile database are undone
   first. A capped source inventory cannot establish checksum uniqueness. Check
   per-record address-range/prefix and aggregate lookup-row bounds before accepting an artifact;
   publish scoped unavailable coverage instead of aborting unrelated artifacts.
5. Write the `debug_symbols` SQLite shard (`out/normalized_symbols/`), per-artifact coverage
   (`out/symbol_coverage/`), raw references/records (`out/raw_artifact_refs/`) and reader receipts
   (`out/reader_executions/`). Return `COMPLETED_WITH_GAPS` for reported reasons, otherwise
   `SUCCEEDED`. Accepted-evidence integrity errors escape as execution failures.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `extract.clang_dwarf` | **CONTAINER** | `1` / `application` | `decide.target` | In-process / undeclared (`T-147`) · [`job.py#L2431`](../../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py#L2431) |
| W1 | `extract.msvc_pdb` | **DET** | `1` / `application` | `decide.target` | In-process / undeclared (`T-147`) · [`job.py#L2434`](../../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py#L2434) |

### Step 3: `acceptance` (1 task)

1. `publish_handoff`: require exactly one selected shard and one deliberately skipped lane inside
   `jobs/job_debug_symbol_indexing/default/attempt_<NNNN>/out/`.
2. Bind the decision, reader evidence, upstream attempt bindings, and counts in
   `accepted-index.json` under `out/debug_symbol_summary/`.
3. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`) carrying the selected lane's gaps (never
   inferring a clean result solely from the existence of a database), seal `attempt_<NNNN>/`
   read-only (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.

Function-scoped source-range queries return original, address-intersecting rows with an explicit
non-exclusive association; they do not manufacture a source line or replace its unit parent.
Unique DWARF statement-table ownership and PDB module ownership support unit-scoped queries.
Mixed PDB private/public inventories are merged by exact name and RVA without inferring sizes.
Array elements and constant DWARF dimension facts are retained; unsupported dynamic bounds and
PDB dimension counts remain unknown. Checksum-less DWARF declarations remain unverified even
when line-table rows have checksums.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `extract.clang_dwarf`, `extract.msvc_pdb` | In-process / undeclared (`T-147`) · [`job.py#L2437`](../../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py#L2437) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `debug_symbol_summary` | `acceptance` | `appsec-review/debug-symbol-indexing/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `normalized_symbols` | `extract` | `appsec-review/retrieval-index/2` | `indexed` | `debug_symbols` | `query_debug_symbols` |
| `raw_artifact_refs` | `extract` | `appsec-review/debug-symbol-inputs/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `reader_executions` | `extract` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `symbol_coverage` | `extract` | `appsec-review/debug-symbol-coverage/1` | `artifact_only` | — | `coverage`, `query_debug_symbols` |
| `target_decision` | `decide` | `appsec-review/debug-symbol-decision/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |
| `max_artifacts` | `50000` |
| `reader` | `{6 keys}` |

### Epistemic Gaps & Fail Gates

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl` via
[`artifacts.py`](../../../src/appsec_review/runtime/artifacts.py) (`GapStreamWriter`), turning each
legacy reason string into canonical `producer_reported_gap` with `retryable: false`; it does not
infer a retry policy from words such as `tool_timeout`. Execution failure instead produces
`producer_failed` with the runtime's retry flag. Neither flag makes a cause advisory or
user-approved. The selected extraction and publication units can repeat a reason, so compare causes
and unit scopes, not just a total count.

| Reason family | Conditions and walk expectation |
|---|---|
| `max_artifacts`, `accepted_artifacts_unavailable`, `native_binary_unavailable` | Candidate enumeration was bounded or no native binary was available. An empty index does not establish successful symbol coverage. |
| `max_input_bytes`, `max_records`, `max_records_total`, `max_output_bytes`, `artifact_integrity_unavailable` | Job-side input/output bounds or unavailable inputs. Inspect each artifact's coverage and the bound reached. Changed accepted hashes are hard integrity failures, not this last unavailable-input reason. |
| `address_range_limit`, `address_lookup_prefix_limit`, `address_lookup_row_limit` | The artifact would exceed the normalized address bounds: 4,096 ranges or 4,096 lookup prefixes for one record, or 2,000,000 lookup rows in one shard. Its records are withheld as a unit; unrelated admitted artifacts remain indexed. |
| `source_inventory_limit`, `source_range_compilation_unit_ambiguous`, `source_range_compilation_unit_unavailable` | Incomplete inventory or non-unique native unit association. Do not infer checksum uniqueness or assign a guessed unit. |
| `array_element_type_unavailable`, `array_dimensions_unavailable` | Missing element reference, dynamic/absent DWARF dimensions or unavailable PDB dimension counts. Retained size/element facts do not imply a complete layout. |
| `debug_symbol_indexing_disabled`, `debug_symbol_reader_unavailable`, `debug_symbols_unavailable`, `missing_debug_artifact`, `ambiguous_debug_artifact`, `reader_failed: <exception type>` | Disabled/missing infrastructure, no unique companion, no records or a caught reader failure. Compare the selected lane, artifact identities and retained execution evidence before authorizing repair. |
| `duplicate_record_keys` | Two records of one binary claim the same position in the debug file, so the export or its reader is wrong. The binary stays without symbols, also when both records are identical; the job continues with the others. |
| `source_mapping_unverified: checksum unavailable`, `source_checksum_invalid`, `source_checksum_algorithm_unsupported`, `source_line_offset_bound`, `source_checksum_ambiguous`, `source_checksum_unverified`, `source_path_ambiguous`, `source_path_maps_unavailable: <reason>`, `native_parent_unavailable` | A source binding or parent relationship was not proved. Unmapped records may remain useful, but cannot supply a verified source span or missing relation. |
| Reader input/execution reasons | `input_limit`, `input_unavailable`, `input_identity_changed`, `output_limit`, `record_limit`, `time_limit`, `depth_limit`, `tool_unavailable`, `tool_identity_unpinned`, `tool_identity_mismatch`, `tool_timeout`, `tool_failed`, `tool_oom`, `image_unavailable`, `image_incompatible`, `export_configuration_invalid`, `malformed_tool_output`. A container failure repeats its reason with the first lines of the tool's error output. Inspect the actual production exporter receipt; host-path tool reasons also exist in the isolated reader seam, not as production PATH discovery. |
| Binary/pairing reasons | `ambiguous_build_id`, `ambiguous_codeview_identity`, `ambiguous_elf_sections`, `dwarf_missing`, `dwarf_supplementary_unavailable`, `elf_build_id_mismatch`, `elf_debuglink_mismatch`, `elf_pairing_unavailable`, `malformed_input`, `pdb_missing`, `pdb_identity_mismatch`, `pdb_invalid_address`, `pdb_invalid_section`, `pe_codeview_missing`, `split_dwarf_unavailable`, `unsupported_binary_format`, `unsupported_codeview_identity`, `unsupported_elf_extended_sections`, `unsupported_elf_format`, `unsupported_pdb_directory`, `unsupported_pdb_format`, `unsupported_pe_format`. Compare actual bytes and format identity; do not change the lane to hide an unsupported input. |
| Common record limitations | `source_paths_unverified`, `variable_locations_not_indexed`, `location_expressions_not_evaluated`, `optimized_debug_information`, `source_checksums_unavailable`, `source_ranges_unavailable`, `functions_without_address_ranges`, `types_recursive_reference`, `types_reference_unavailable`, `type_member_location_unavailable`, `type_layouts_unavailable`, `inline_frames_not_emitted`. These describe unavailable families or incomplete normalization, not an absence of vulnerable behavior. |
| Additional DWARF limitations | `address_ranges_unavailable`, `dwarf_compilation_units_unavailable`, `dwarf_reference_cycle`, `dwarf_reference_unavailable`, `dwarf_type_units_unavailable`, `functions_unavailable`, `inline_ranges_unavailable`, `source_ranges_file_unavailable`, `source_ranges_unterminated_sequence`, `type_size_unavailable`, `unsupported_dwarf_version`. Compare the bounded export and the native debug sections. |
| Additional PDB limitations | `compilation_units_unavailable`, `function_parameters_truncated`, `function_parameters_unavailable`, `function_ranges_unavailable`, `function_record_unsupported`, `function_signature_unavailable`, `functions_without_image_address`, `id_stream_malformed`, `module_source_names_truncated`, `module_source_names_unavailable`, `module_table_malformed`, `pdb_count_incomplete`, `pdb_export_identity_mismatch`, `pdb_export_identity_unavailable`, `pdb_module_malformed`, `pdb_private_symbols_stripped`, `pdb_records_partial`, `pdb_subsection_unsupported`, `pdb_type_cycle`, `public_symbol_stream_malformed`, `public_symbols_have_no_lengths_or_signatures`, `signature_parameter_names_unavailable`, `source_checksum_reference_unavailable`, `source_checksum_unsupported`, `source_line_address_invalid`, `source_line_table_too_large`, `source_name_table_unavailable`, `source_name_unavailable`, `type_fields_unavailable`, `type_layout_member_unsupported`, `type_members_truncated`, `type_name_unavailable`, `type_primitive_unavailable`, `type_record_malformed`, `type_record_unsupported`, `type_stream_malformed`. Public-only symbols do not establish lengths, signatures or source mappings. `pdb_records_partial` carries the indexed and available counts of a read stopped by a limit. |
| Native inline-data limitations | `inline_annotation_address_invalid`, `inline_annotation_opcode_unsupported`, `inline_annotation_parent_range_mismatch`, `inline_annotation_ranges_ambiguous`, `inline_annotations_malformed`, `inline_frames_without_function`, `inline_native_parent_invalid`, `inline_separated_code_unavailable`. Compare native CodeView data rather than inventing inline frames. |
| Decision, accepted input, image, isolation, launcher, output receipt or publication mismatch | Fail execution/publication and preserve the integrity evidence. A generic runtime retry flag does not authorize accepting changed evidence. |

The reader reason families come from
[binary checks](../../../src/appsec_review/debug_symbols/_reader_binary.py),
[DWARF](../../../src/appsec_review/debug_symbols/_reader_dwarf.py),
[PDB](../../../src/appsec_review/debug_symbols/_reader_pdb.py),
[native CodeView](../../../src/appsec_review/debug_symbols/_reader_codeview.py),
[reader orchestration](../../../src/appsec_review/debug_symbols/readers.py) and
[container execution](../../../src/appsec_review/debug_symbols/execution.py).
The unselected lane is deliberate non-applicability, not a missing-reader gap. A walk must stop
on any other cause not on its confirmed expected-gap list.

### Acceptance Checks (Charter A–D)

Apply the [four walk checks](../../processes/walk-charter.md#5-accepting-a-job-the-four-checks):

- **A. Inputs:** verify consumed `job_artifact_indexing`, `job_target_catalog/source_files`, and
  optional `job_language_build` `current` attempt bindings, snapshot, binary/debug hashes, compiler
  target, reader image/release and decision fingerprint.
- **B. Independent comparison:** compare representative symbols, addresses, PDB GUID/age or ELF
  pairing, layouts and inline frames with independent bounded native-reader output. Verify claimed
  source checksums and byte/line ranges independently. Check coverage queries as well as populated
  queries; do not inspect raw records in `out/raw_artifact_refs/` through a public retrieval grant.
- **C. Gaps:** reconcile per-artifact coverage, reason families, selected/unselected lanes and
  streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes. A tool crash, unsupported family
  or unverified mapping remains a named limitation even when other symbols were extracted.
- **D. Baseline:** record the accepted compiler/debug corpus, source identities, expected
  unsupported families and approved reader environment. A new image or changed pairing is not
  automatically equivalent evidence.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_debug_symbol_indexing/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity` (including reader
identity, declared component releases, and the frozen execution plan), and upstream `current`
attempt bindings match. Topological `--restart-from-job` unlinks `current` on
`job_debug_symbol_indexing` and all transitive descendants while keeping valid upstream `*/current`
symlinks and historical `attempt_<NNNN>` directories intact; any rerun executes as a whole in a
fresh `jobs/job_debug_symbol_indexing/default/attempt_<NNNN>/` directory without salvaging partial
unit checkpoints across attempts, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. Changes to compiler target, accepted artifact bytes, source snapshot,
upstream `current` attempts, reader identity, declared release, image or material policy invalidate
whole-job reuse, and missing declared release identity disables reuse. See
[resume](../../architecture/jobs-and-runtime.md),
[input contracts](../../architecture/job-input-contracts.md),
[retrieval identity](../../architecture/python-and-retrieval.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[debug-symbol-indexing](../../architecture/debug-symbol-indexing.md#tuning-and-whole-job-recovery-job_debug_symbol_indexing).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_debug_symbol_indexing/test_debug_symbol_indexing_graph.py`<br>`tests/integration/job_debug_symbol_indexing/test_debug_symbol_execution.py`<br>`tests/integration/job_debug_symbol_indexing/test_debug_symbol_end_to_end.py`<br>`tests/integration/job_artifact_indexing/test_artifact_indexing_scale.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_debug_symbol_indexing/test_audit_regressions.py`<br>`tests/unit/job_debug_symbol_indexing/test_payload_admission.py`<br>`tests/test_debug_symbol_readers.py`<br>`tests/test_debug_symbol_retrieval.py`<br>`tests/test_debug_symbol_image_tools.py`<br>`tests/unit/job_debug_symbol_indexing/test_contract.py`<br>`tests/unit/job_debug_symbol_indexing/test_job_graph.py`<br>`tests/unit/job_debug_symbol_indexing/test_workflow.py`<br>`tests/unit/job_debug_symbol_indexing/test_settings.py`<br>`tests/unit/job_debug_symbol_indexing/test_host_bindings.py`<br>`tests/unit/job_debug_symbol_indexing/test_accepted_inputs.py`<br>`tests/unit/job_debug_symbol_indexing/test_decision.py`<br>`tests/unit/job_debug_symbol_indexing/test_probe_and_privacy.py`<br>`tests/unit/job_debug_symbol_indexing/test_sources.py`<br>`tests/unit/job_debug_symbol_indexing/test_source_bounds.py`<br>`tests/unit/job_debug_symbol_indexing/test_extract.py`<br>`tests/unit/job_debug_symbol_indexing/test_normalize.py`<br>`tests/unit/job_debug_symbol_indexing/test_publish.py`<br>`tests/unit/job_debug_symbol_indexing/test_accepted_loader.py`<br>`tests/unit/job_debug_symbol_indexing/test_metrics.py` |
