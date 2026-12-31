---
title: "Debug-symbol indexing job"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_debug_symbol_indexing"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# Debug-symbol indexing job

## Purpose

`job_debug_symbol_indexing` turns accepted native binary/debug artifacts into bounded,
build-bound symbols, layouts, inline frames and source relationships. It answers which debug
facts the selected compiler lane can establish, and where that evidence is unavailable. It
does not rebuild or execute the target, fetch symbols, treat a filename as pairing evidence,
or turn an unverified debug source path into a source citation. Symbols and coverage are not
vulnerability judgments.

<!-- generated:begin job=job_debug_symbol_indexing -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

debug_symbol_indexing

Job: `job_debug_symbol_indexing`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py#L2443) |
| `decide` | `decide.target` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py#L2436) |
| `extract` | `extract.clang_dwarf` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py#L2437) |
| `extract` | `extract.msvc_pdb` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py#L2440) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `debug_symbol_summary` | `acceptance` | `appsec-review/debug-symbol-indexing/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `normalized_symbols` | `extract` | `appsec-review/retrieval-index/2` | indexed | `debug_symbols` | `query_debug_symbols` |
| `raw_artifact_refs` | `extract` | `appsec-review/debug-symbol-inputs/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `reader_executions` | `extract` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `symbol_coverage` | `extract` | `appsec-review/debug-symbol-coverage/1` | artifact_only | Not indexed | `coverage`, `query_debug_symbols` |
| `target_decision` | `decide` | `appsec-review/debug-symbol-decision/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_debug_symbol_indexing/test_debug_symbol_indexing_graph.py`<br>`tests/integration/job_debug_symbol_indexing/test_debug_symbol_execution.py`<br>`tests/integration/job_debug_symbol_indexing/test_debug_symbol_end_to_end.py`<br>`tests/integration/job_artifact_indexing/test_artifact_indexing_scale.py` |
| live | None declared |
| unit | `tests/unit/job_debug_symbol_indexing/test_audit_regressions.py`<br>`tests/unit/job_debug_symbol_indexing/test_payload_admission.py`<br>`tests/test_debug_symbol_readers.py`<br>`tests/test_debug_symbol_retrieval.py`<br>`tests/test_debug_symbol_image_tools.py`<br>`tests/unit/job_debug_symbol_indexing/test_contract.py`<br>`tests/unit/job_debug_symbol_indexing/test_job_graph.py`<br>`tests/unit/job_debug_symbol_indexing/test_workflow.py`<br>`tests/unit/job_debug_symbol_indexing/test_settings.py`<br>`tests/unit/job_debug_symbol_indexing/test_host_bindings.py`<br>`tests/unit/job_debug_symbol_indexing/test_accepted_inputs.py`<br>`tests/unit/job_debug_symbol_indexing/test_decision.py`<br>`tests/unit/job_debug_symbol_indexing/test_probe_and_privacy.py`<br>`tests/unit/job_debug_symbol_indexing/test_sources.py`<br>`tests/unit/job_debug_symbol_indexing/test_source_bounds.py`<br>`tests/unit/job_debug_symbol_indexing/test_extract.py`<br>`tests/unit/job_debug_symbol_indexing/test_normalize.py`<br>`tests/unit/job_debug_symbol_indexing/test_publish.py`<br>`tests/unit/job_debug_symbol_indexing/test_accepted_loader.py`<br>`tests/unit/job_debug_symbol_indexing/test_metrics.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_artifact_indexing`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_debug_symbol_indexing"]
  producer0["job_target_catalog"]
  input0["source_files"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_artifact_indexing"]
  input1["artifact_catalog"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_artifact_indexing"]
  input2["archive_members"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_artifact_indexing"]
  input3["artifact_relationships"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_artifact_indexing"]
  input4["artifact_index_summary"]
  input_schema4["appsec-review/artifact-indexing/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_language_build"]
  input5["topology_refinement_inputs"]
  input_schema5["appsec-review/build-topology-refinement/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_language_build"]
  input6["build_actions"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_language_build"]
  input7["jvm_build_actions"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_language_build"]
  input8["language_build_receipts"]
  input_schema8["appsec-review/language-build-handoff/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_language_build"]
  input9["build_workspaces"]
  input_schema9["application/octet-stream"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  output0["debug_symbol_summary"]
  output_schema0["appsec-review/debug-symbol-indexing/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["normalized_symbols"]
  output_schema1["appsec-review/retrieval-index/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["raw_artifact_refs"]
  output_schema2["appsec-review/debug-symbol-inputs/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["reader_executions"]
  output_schema3["appsec-review/container-execution/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["symbol_coverage"]
  output_schema4["appsec-review/debug-symbol-coverage/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["target_decision"]
  output_schema5["appsec-review/debug-symbol-decision/2"]
  job --> output5
  output5 -. schema .-> output_schema5
```

<!-- generated:end -->

## Process

The [job implementation](../../src/appsec_review/jobs/job_debug_symbol_indexing/job.py) owns
selection, normalization and publication. [Reader operations](debug-symbol-indexing.md) owns
the managed-image procedure and configured bounds; the [design](../architecture/debug-symbol-indexing.md)
owns the symbol/query contract. This job has no model dispatch.

### `decide`

1. `target`: resolve `artifact_catalog` (`job_artifact_indexing`) and optional
   `language_build_receipts` via `Job.consumes` (`ctx.inputs(...)`,
   `ctx.sqlite_inputs(...)`, `ctx.read_json_inputs(...)`) from `jobs/<upstream>/*/current/out/`,
   verifying run, snapshot, and artifact identities. Bind each accepted `build_outcome="built"`
   artifact to its recorded build image, including provenance-gapped receipts; never recover
   `rejected_artifacts`.
2. Enumerate bounded native candidates, counting debug companions against the AAA-scale
   `max_artifacts` budget (`50,000` default, configurable up to `1,000,000`, with
   `reader.max_records = 1000000` under [T-5275](../TODO.md)). Record `max_artifacts` or
   `accepted_artifacts_unavailable` as needed; a corrupt identity fails execution.
3. Freeze `compiler_target`, the single selected lane, settings, reader identity, input hashes
   and production execution plan in `decision.json` under `out/target_decision/`. Both the
   declaration and readers use `appsec-review/debug-symbol-decision/2`; this is routing metadata,
   not another symbol index.

### `extract`

[Windows build receipts](windows-msvc-build.md) supply candidate bytes; the symbol lane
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
   ([large PDB](debug-symbol-indexing.md#reading-a-pdb)).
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

### `acceptance`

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

## Dataflow

```mermaid
flowchart TD
  artifact["jobs/{job_artifact_indexing,job_language_build}/*/current/out/"] --> job_debug_symbol_indexing
  source["jobs/job_target_catalog/*/current/out/source_files/"] --> selected
  job_debug_symbol_indexing --> decide["decide.target"]
  decide --> decision["out/target_decision/: frozen compiler route"]
  decision --> dwarf["extract.clang_dwarf"]
  decision --> pdb["extract.msvc_pdb"]
  dwarf --> selected["Selected lane: verify, extract, normalize"]
  pdb --> selected
  dwarf --> skipped["Other lane: SKIPPED_NA, no index"]
  pdb --> skipped
  selected --> index["out/{normalized_symbols,symbol_coverage}/"]
  selected --> protected["out/{raw_artifact_refs,reader_executions}/"]
  selected --> gaps["streaming gaps.jsonl (producer-gap/1)"]
  selected --> failure["Integrity failure -> rejected execution"]
  index --> publish["acceptance.publish_handoff -> out/debug_symbol_summary/"]
  skipped --> publish
  protected --> publish
  publish --> manifest["chmod a-w + atomic current -> attempt_<NNNN>"]
  gaps --> manifest
  manifest --> query["query_debug_symbols: bounded normalized facts / coverage"]
```

## Gaps

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl` via
[`artifacts.py`](../../src/appsec_review/runtime/artifacts.py) (`GapStreamWriter`), turning each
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
[binary checks](../../src/appsec_review/debug_symbols/_reader_binary.py),
[DWARF](../../src/appsec_review/debug_symbols/_reader_dwarf.py),
[PDB](../../src/appsec_review/debug_symbols/_reader_pdb.py),
[native CodeView](../../src/appsec_review/debug_symbols/_reader_codeview.py),
[reader orchestration](../../src/appsec_review/debug_symbols/readers.py) and
[container execution](../../src/appsec_review/debug_symbols/execution.py).
The unselected lane is deliberate non-applicability, not a missing-reader gap. A walk must stop
on any other cause not on its confirmed expected-gap list.

## Acceptance

Apply the [four walk checks](../processes/walk-charter.md#5-accepting-a-job-the-four-checks):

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

## Resume and invalidation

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
[resume](../architecture/jobs-and-runtime.md),
[input contracts](../architecture/job-input-contracts.md),
[retrieval identity](../architecture/python-and-retrieval.md),
[job-local operational tuning](job-tuning.md) and
[debug-symbol-indexing](../architecture/debug-symbol-indexing.md#tuning-and-whole-job-recovery-job_debug_symbol_indexing).
