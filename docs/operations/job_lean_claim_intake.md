---
title: "Collecting findings for Lean to decide"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_claim_intake"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Collecting findings for Lean to decide

## Purpose

`job_lean_claim_intake` collects findings into one set of claims about the reviewed source, so that
later jobs can prove or disprove them. It is off by default and decides nothing itself. The jobs that use the claims
need [the Lean fleet](job_lean_model_generation.md#before-you-switch-the-lean-jobs-on) (`APPSEC_REVIEW_LEAN_FLEET`).

- Every input record becomes a claim, or is listed as excluded with a reason.
- Claims from earlier rounds are followed to the code as it is now. None is dropped.

## Process

### `collect`

One unit, `collect.claims`, does all of the work:

1. Read the intake record and the source history of the run, and work out
   [which commit the source is](#which-source-a-claim-is-about). Check that the target's files are still the ones
   the run recorded.
2. Read the function inventory of every build. Each has to be about this source, and no two may be of the same
   build.
3. Read the vulnerability lists, the SARIF files and, if `run_findings` is on, the findings of this run. A
   record that can't be used is listed as excluded, with the reason. So are findings of this run that aren't in
   the [filtered issue stream](../architecture/filtered-issue-stream.md).
4. Load the previous run and its rounds, and [follow every earlier claim](#earlier-claims) to the code as it is
   now.
5. Join new and earlier claims into one set. Its hash is the hash that later jobs name.
6. Search the target's source for functions that are no longer compiled.
7. Write the claim set and the document that accounts for each claim. The output check compares the two and
   refuses a claim that only one of them has.

## Dataflow

```mermaid
flowchart LR
  lists["Vulnerability lists"] --> job["job_lean_claim_intake"]
  record["Run intake and source history"] --> job
  sarif["SARIF files"] --> job
  run["This run's findings"] --> job
  inventory["Function inventory"] --> job
  round["Previous run and rounds"] --> job
  source["Target source"] --> job
  job --> claims["lean-claim-set.json: the claims"]
  job --> account["lean-claim-intake.json: where each came from"]
```

## Turn it on

Put supplied files inside the repository and outside the target, then edit the existing settings in
`appsec-review.toml`:

```toml
[jobs.job_lean_claim_intake.settings]
enabled = true
run_findings = true
run_states = []
lists = [{ path = "path/to/list.json", sha256 = "<SHA-256 of the file>" }]
sarif = [{ path = "path/to/alerts.sarif", sha256 = "<SHA-256 of the file>", source_id = "codeql" }]
```

| Setting | Meaning |
| --- | --- |
| `run_findings` | Include the findings of `job_inference_security_review` that are in the [filtered issue stream](../architecture/filtered-issue-stream.md). This needs the review data index, so the job fails when the run has none. Lists and SARIF files don't need it. |
| `run_states` | Include only findings in these states. Empty means all. The rest are listed as excluded. |
| `lists` | Vulnerability lists, each with its path and SHA-256. |
| `sarif` | SARIF files. `source_id` is part of every alert's claim ID, so keep it the same between rounds. `query_suite` is optional. |

The target's name, the previous rounds and the previous run come from the `target`, `previous_rounds` and
`previous_run` settings of [`job_lean_model_generation`](job_lean_model_generation.md). The job fails when
it has neither a source of findings nor an earlier round or run.

## Vulnerability list format

The format is
[`lean-vulnerability-list.schema.json`](../schemas/lean/lean-vulnerability-list.schema.json). Every
field is required. Use `null` for what you don't know.

```json
{
  "schema": "appsec-review/lean-vulnerability-list/1",
  "list_id": "supplied",
  "source_kind": "vulnerability_list",
  "target": "example",
  "snapshots": [{
    "target": "example", "snapshot_id": "reviewed",
    "content_algorithm": null, "content_sha256": null,
    "git_sha": "0123456789abcdef0123456789abcdef01234567"
  }],
  "findings": [{
    "finding_id": "V-1", "snapshot_id": "reviewed",
    "title": "Read past the end of the packet",
    "statement": "parse_header reads four bytes without checking that the packet has them.",
    "cwe": "CWE-125", "property_class": null,
    "locations": [{
      "path": "src/packet.cpp", "start_line": 42, "end_line": null, "start_column": null,
      "function": "parse_header", "line_sha256": null
    }],
    "history": null
  }]
}
```

- Keep a finding's `finding_id` the same between rounds.
- A finding that can't be read is excluded without losing the others.
- Fields outside the format, such as a benchmark's answers, are never copied. Only their names are
  reported.

## Which source a claim is about

A run knows its source by a hash of the files. Lists and scans know it by commit. The job links the
two only when the run shows that its files match a commit:

1. The acquisition record says the files match the commit it fetched.
2. Otherwise, exactly one source history covers the whole target, has no submodules, and matches the
   files exactly.

Otherwise the commit is reported as not established, and claims that name only a commit stay
separate from this source.

A scan in a SARIF file that names another commit keeps its alerts, but not as claims about this source.

### Scans that name no commit

Such a scan may have been made of another version, where a line number means other code. The job
compares what the scan carries with this source: the hash of the file, and the text of `snippet` in
`region` and `contextRegion`. The claim's `source_check` has the result as its `basis`:

| Basis | What was found | What happens to the claim |
| --- | --- | --- |
| `file_hash` | The file has the hash that the scan names. | Accepted. |
| `text` | The text at every place is the same. | Accepted. |
| `text_in_changed_file` | The text at every place is the same, but the file has another hash. | Accepted with a remark. |
| `nothing_to_compare` | At least one of its places has neither. | Accepted with a remark. |
| `differs` | A place or a step of the data flow has other text or another hash, or doesn't exist. | Not attached to the code there. |

- The remark is `source_version_not_confirmed` in the claim's `gaps`. The report shows it with the decision. It
  stays with the claim in later runs until a scan confirms the source.
- A claim that differs has `location_not_in_snapshot` in its `gaps`, and `differs` lists the places. Later jobs
  leave it undecided, also when code at that line could be proved safe.
- Text is compared line by line, without the spaces around each line. The text itself is not published.
- `commit` means that the scan names this commit, and nothing was compared. `source_check` is null for lists, for
  this run's findings and for claims about another source.
- An earlier claim keeps the place it was followed to, also when the same file is supplied again and its text no
  longer matches the changed source. If a different file has such an alert, both claims are kept.
- Claims saved before this check existed were never compared. If they came from a scan that names no commit, start
  once without the previous run.

## Earlier claims

| What happened | Result |
| --- | --- |
| The same finding is reported again | It continues the earlier claim and keeps its ID. The record also has the ID and the state that the source gave it this time. |
| Nothing reports it any more | It is kept. Only a later job can end a claim, with a recorded reason. |
| A new finding may be the same, but this can't be shown | Both are kept. The new one lists the other in `may_repeat`. |
| A new finding reuses an ID for something else | Both are kept. The new one gets the suffix `.again-2`. |
| Its code moved or was edited | The claim gets the new location. |
| Its code is no longer compiled | The target's source is searched for the function's definition. |

A claim that no contract covered comes from the previous run. It is followed in every build of the target.
If its code is in several builds, the first one in name order that still has it gives the new location.
A claim about code that is not compiled, such as a script, stays as it was.

A round can only be followed in the build profile it was decided for. If this run has no function inventory
of that profile, for example because the build failed, the claims of that round are kept with the status
`unknown`, and a gap names the contract and the profile. Rounds of other profiles are followed as usual. The
later jobs leave such a claim undecided and give the missing inventory as the reason. Its earlier decision
is only listed as the earlier one and does not count for this run.

The inventory lists only compiled code, so code excluded by `#if` looks deleted there. Read
`definitions_in_source` before calling code removed:

- `0` means the search found no definition.
- A higher number means the source may still have the code.
- `null` with a `removed` status means the search couldn't rule it out.

## Acceptance

Apply the [four walk checks](../processes/walk-charter.md#5-accepting-a-job-the-four-checks):

- **A. Inputs:** `lean-claim-intake.json` names the commit and how it was established, the hash of every list, SARIF
  file and inventory, and the previous run and rounds. Compare them with the settings and with what this run
  published.
- **B. Independent comparison:** take a few records of each source and look for them in the claim set by hand. Path,
  line, function and text have to be those of the record. For an earlier claim whose code moved, open the new
  location in the source and check that it is the same code. For a scan that names no commit, do this for a claim of
  each `source_check` basis.
- **C. Gaps:** match each gap to a source or claim. For each source, `new`, `continued` and `excluded` together
  have to explain its `records`. A source with far fewer claims than expected is a finding about the job, even
  without a gap.
- **D. Baseline:** compare the counts of each source, and of new, continued and carried claims, with the previous
  run. No earlier claim may be missing.

## Resume and invalidation

The runtime reuses or reruns the whole job, and nothing is read from an earlier attempt. The job runs again
when the target, its settings, its [code](recovery-repair.md#lean-jobs-repeat-when-their-code-changes)
or a job it reads from has changed. New `previous_rounds` or a new `previous_run` count as well, because `job_lean_model_generation` then runs again first.

A supplied file is known by the SHA-256 in the settings. After changing the file, change the setting too. Until
then a finished job is still reused, and a job that runs refuses the file.

None of its gaps is retryable, so a resume does not repeat a job that finished with gaps. If an inventory is
missing because a tool failed, `job_lean_model_generation` asks for the retry, and this job then runs again
after it.

## Published files

| File | Contents |
| --- | --- |
| `lean_claim_set/lean-claim-set.json` | Claims, sources and excluded records. This is what later jobs read. |
| `lean_claim_intake/lean-claim-intake.json` | For each claim: its source, whether it is new, continued or carried, what changed, where it is compiled and how its source version was checked. Also the commit, source counts and searches for removed code. |

## Gaps

The job completes with gaps, and still publishes every claim, when:

- the commit isn't established
- no function inventory was published
- a list has fields outside the format, or records that can't be read
- a scan names no commit, and its text or file hash differs from this source or can't confirm it
- claims are about another source, or name a place this source doesn't have
- an earlier claim can't be matched to compiled code, or its uncompiled code may still be in the source
- a previous round's build profile has no inventory in this run
- a new claim may repeat an earlier one

It fails, and publishes nothing, when:

- a supplied file or previous round doesn't match its SHA-256
- a list, inventory or previous round is about something else
- the target changed during the run
- the previous rounds leave out claims of their run, or are not those the previous run lists
- two previous rounds follow the same claim to different code

<!-- generated:begin job=job_lean_claim_intake -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

Turn supplied, scanned, reviewed and earlier findings into one set of claims about this source.

Job: `job_lean_claim_intake`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `collect` | `collect.claims` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_lean_claim_intake/job.py#L277) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | current_out | optional | gap |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | current_out | required | reject |
| `job_cbmc_analysis` | `cbmc_plan` | `appsec-review/cbmc-plan/1` | current_out | optional | gap |
| `job_cbmc_analysis` | `cbmc_results` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cbmc_analysis` | `cbmc_coverage` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cbmc_analysis` | `cbmc_summary` | `appsec-review/cbmc-summary/1` | current_out | required | reject |
| `job_cbmc_analysis` | `cbmc_raw` | `application/octet-stream` | current_out | optional | gap |
| `job_esbmc_analysis` | `esbmc_plan` | `appsec-review/esbmc-plan/1` | current_out | optional | gap |
| `job_esbmc_analysis` | `esbmc_results` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_esbmc_analysis` | `esbmc_coverage` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_esbmc_analysis` | `esbmc_summary` | `appsec-review/esbmc-summary/1` | current_out | required | reject |
| `job_esbmc_analysis` | `esbmc_raw` | `application/octet-stream` | current_out | optional | gap |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | current_out | required | reject |
| `job_change_context_analysis` | `operator_exports` | `application/json` | current_out | optional | gap |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | current_out | required | reject |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | current_out | required | reject |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_library_reachability` | `library_reachability_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | current_out | required | reject |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | current_out | required | reject |
| `job_review_data_indexing` | `accepted_input_summary` | `appsec-review/review-data-indexing-inputs/2` | current_out | required | reject |
| `job_review_data_indexing` | `cross_domain_links` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_data_indexing` | `index_manifest` | `appsec-review/retrieval-manifest/2` | current_out | required | reject |
| `job_review_data_indexing` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | current_out | optional | gap |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | current_out | required | reject |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | current_out | required | reject |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | current_out | required | reject |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | current_out | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | current_out | required | reject |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_tm7` | `application/xml+tm7` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_otm` | `otm/0.2.0` | current_out | optional | gap |
| `job_threat_model_generation` | `generated_sarif` | `application/sarif+json;version=2.1.0` | current_out | optional | gap |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | current_out | required | reject |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | current_out | required | reject |
| `job_inference_security_review` | `independent_club_verification` | `appsec-review/independent-club-verification/1` | current_out | optional | gap |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | current_out | required | reject |
| `job_inference_security_review` | `issue_gate` | `appsec-review/issue-gate/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_snapshot_inventory` | `appsec-review/lean-snapshot-inventory/1` | current_out | optional | gap |
| `job_lean_model_generation` | `lean_generated_sources` | `appsec-review/lean-generated-source/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `lean_claim_intake` | `collect` | `appsec-review/lean-claim-intake/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `lean_claim_set` | `collect` | `appsec-review/lean-claim-set/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/unit/job_lean_claim_intake/test_claim_intake.py`<br>`tests/unit/job_lean_claim_intake/test_scan_source.py`<br>`tests/unit/lean_determination/test_continuity.py`<br>`tests/unit/lean_determination/test_source_search.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_inference_security_review`, `job_lean_model_generation`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_lean_claim_intake"]
  producer0["job_artifact_indexing"]
  input0["artifact_catalog"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_artifact_indexing"]
  input1["archive_members"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_artifact_indexing"]
  input2["artifact_relationships"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_artifact_indexing"]
  input3["artifact_index_summary"]
  input_schema3["appsec-review/artifact-indexing/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_artifact_security_analysis"]
  input4["artifact_security_observations"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_binary_evidence_indexing"]
  input5["binary_functions"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_binary_evidence_indexing"]
  input6["binary_pseudo_c"]
  input_schema6["appsec-review/binary-source-backing/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_binary_evidence_indexing"]
  input7["binary_evidence_summary"]
  input_schema7["appsec-review/binary-evidence-index/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_cbmc_analysis"]
  input8["cbmc_plan"]
  input_schema8["appsec-review/cbmc-plan/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_cbmc_analysis"]
  input9["cbmc_results"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_cbmc_analysis"]
  input10["cbmc_coverage"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_cbmc_analysis"]
  input11["cbmc_summary"]
  input_schema11["appsec-review/cbmc-summary/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_cbmc_analysis"]
  input12["cbmc_raw"]
  input_schema12["application/octet-stream"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_esbmc_analysis"]
  input13["esbmc_plan"]
  input_schema13["appsec-review/esbmc-plan/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_esbmc_analysis"]
  input14["esbmc_results"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_esbmc_analysis"]
  input15["esbmc_coverage"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_esbmc_analysis"]
  input16["esbmc_summary"]
  input_schema16["appsec-review/esbmc-summary/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_esbmc_analysis"]
  input17["esbmc_raw"]
  input_schema17["application/octet-stream"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_change_context_analysis"]
  input18["change_context"]
  input_schema18["appsec-review/retrieval-index/2"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_change_context_analysis"]
  input19["change_context_documents"]
  input_schema19["appsec-review/change-context-analysis/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_change_context_analysis"]
  input20["operator_exports"]
  input_schema20["application/json"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_ci_configuration_analysis"]
  input21["ci_observations"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_ci_configuration_analysis"]
  input22["ci_findings"]
  input_schema22["appsec-review/retrieval-index/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_ci_configuration_analysis"]
  input23["ci_documents"]
  input_schema23["appsec-review/ci-configuration-analysis-handoff/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_clang_static_analysis"]
  input24["clang_static_observations"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_clang_static_analysis"]
  input25["clang_static_scope_coverage"]
  input_schema25["appsec-review/cpp-index-coverage/1"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_code_graph_index"]
  input26["code_graph_facts"]
  input_schema26["appsec-review/graph-fact/1"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_code_graph_index"]
  input27["alternate_cpg_index"]
  input_schema27["appsec-review/alternate-cpg/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_codeql_analysis"]
  input28["codeql_predecessor_import"]
  input_schema28["appsec-review/codeql-predecessor-import/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_codeql_analysis"]
  input29["codeql_graph_export"]
  input_schema29["appsec-review/codeql-graph-export/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_codeql_analysis"]
  input30["codeql_observations"]
  input_schema30["appsec-review/codeql-sarif-normalizer/4"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_codeql_analysis"]
  input31["codeql_plan_and_summary"]
  input_schema31["appsec-review/codeql-analysis-handoff/1"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_cpg_analysis"]
  input32["cpg_graph_coverage"]
  input_schema32["appsec-review/retrieval-index/2"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_cpg_analysis"]
  input33["cpg_scope_coverage"]
  input_schema33["appsec-review/cpp-index-coverage/1"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_cpp_compiled_analysis"]
  input34["cpp_build_graph"]
  input_schema34["appsec-review/retrieval-index/2"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_cpp_compiled_analysis"]
  input35["clang_ast"]
  input_schema35["appsec-review/retrieval-index/2"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_cpp_compiled_analysis"]
  input36["llvm_ir"]
  input_schema36["appsec-review/retrieval-index/2"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_cpp_compiled_analysis"]
  input37["infer_observations"]
  input_schema37["appsec-review/retrieval-index/2"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_cpp_compiled_analysis"]
  input38["binary_symbols"]
  input_schema38["appsec-review/retrieval-index/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_cpp_compiled_analysis"]
  input39["cpp_blocked_branches"]
  input_schema39["appsec-review/retrieval-index/2"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_cpp_symbol_index"]
  input40["clangd_symbols"]
  input_schema40["appsec-review/retrieval-index/2"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_cpp_symbol_index"]
  input41["clangd_coverage"]
  input_schema41["appsec-review/cpp-index-coverage/1"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_debug_symbol_indexing"]
  input42["normalized_symbols"]
  input_schema42["appsec-review/retrieval-index/2"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_debug_symbol_indexing"]
  input43["symbol_coverage"]
  input_schema43["appsec-review/debug-symbol-coverage/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_dependency_intelligence"]
  input44["native_advisory_observations"]
  input_schema44["appsec-review/retrieval-index/2"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_library_reachability"]
  input45["library_reachability_observations"]
  input_schema45["appsec-review/retrieval-index/2"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_dependency_intelligence"]
  input46["dependency_context"]
  input_schema46["appsec-review/retrieval-index/2"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_dependency_intelligence"]
  input47["dependency_intelligence_handoff"]
  input_schema47["appsec-review/dependency-intelligence-handoff/1"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  producer48["job_evidence_collection"]
  input48["static_tool_observations"]
  input_schema48["appsec-review/retrieval-index/2"]
  producer48 --> input48 --> job
  input48 -. schema .-> input_schema48
  producer49["job_language_build"]
  input49["topology_refinement_inputs"]
  input_schema49["appsec-review/build-topology-refinement/1"]
  producer49 --> input49 --> job
  input49 -. schema .-> input_schema49
  producer50["job_language_build"]
  input50["build_actions"]
  input_schema50["appsec-review/retrieval-index/2"]
  producer50 --> input50 --> job
  input50 -. schema .-> input_schema50
  producer51["job_language_build"]
  input51["jvm_build_actions"]
  input_schema51["appsec-review/retrieval-index/2"]
  producer51 --> input51 --> job
  input51 -. schema .-> input_schema51
  producer52["job_language_build"]
  input52["language_build_receipts"]
  input_schema52["appsec-review/language-build-handoff/2"]
  producer52 --> input52 --> job
  input52 -. schema .-> input_schema52
  producer53["job_language_build"]
  input53["build_workspaces"]
  input_schema53["application/octet-stream"]
  producer53 --> input53 --> job
  input53 -. schema .-> input_schema53
  producer54["job_post_build_security_assessment"]
  input54["build_security"]
  input_schema54["appsec-review/retrieval-index/2"]
  producer54 --> input54 --> job
  input54 -. schema .-> input_schema54
  producer55["job_post_build_security_assessment"]
  input55["build_security_documents"]
  input_schema55["appsec-review/post-build-security-assessment/1"]
  producer55 --> input55 --> job
  input55 -. schema .-> input_schema55
  producer56["job_profile_data"]
  input56["profile_data"]
  input_schema56["appsec-review/retrieval-index/2"]
  producer56 --> input56 --> job
  input56 -. schema .-> input_schema56
  producer57["job_profile_data"]
  input57["profile_data_handoff"]
  input_schema57["appsec-review/profile-data-handoff/1"]
  producer57 --> input57 --> job
  input57 -. schema .-> input_schema57
  producer58["job_review_data_indexing"]
  input58["accepted_input_summary"]
  input_schema58["appsec-review/review-data-indexing-inputs/2"]
  producer58 --> input58 --> job
  input58 -. schema .-> input_schema58
  producer59["job_review_data_indexing"]
  input59["cross_domain_links"]
  input_schema59["appsec-review/retrieval-index/2"]
  producer59 --> input59 --> job
  input59 -. schema .-> input_schema59
  producer60["job_review_data_indexing"]
  input60["precomputed_products"]
  input_schema60["appsec-review/retrieval-index/2"]
  producer60 --> input60 --> job
  input60 -. schema .-> input_schema60
  producer61["job_review_data_indexing"]
  input61["index_manifest"]
  input_schema61["appsec-review/retrieval-manifest/2"]
  producer61 --> input61 --> job
  input61 -. schema .-> input_schema61
  producer62["job_review_data_indexing"]
  input62["validation_snapshot"]
  input_schema62["appsec-review/validation-snapshot/2"]
  producer62 --> input62 --> job
  input62 -. schema .-> input_schema62
  producer63["job_review_prioritization"]
  input63["priority_items"]
  input_schema63["appsec-review/retrieval-index/2"]
  producer63 --> input63 --> job
  input63 -. schema .-> input_schema63
  producer64["job_review_prioritization"]
  input64["prioritization_documents"]
  input_schema64["appsec-review/review-prioritization/1"]
  producer64 --> input64 --> job
  input64 -. schema .-> input_schema64
  producer65["job_security_tagging"]
  input65["tag_assignments"]
  input_schema65["appsec-review/tag-assignment/1"]
  producer65 --> input65 --> job
  input65 -. schema .-> input_schema65
  producer66["job_security_tagging"]
  input66["tagging_documents"]
  input_schema66["appsec-review/security-tagging-handoff/1"]
  producer66 --> input66 --> job
  input66 -. schema .-> input_schema66
  producer67["job_source_history_analysis"]
  input67["history_signals"]
  input_schema67["appsec-review/retrieval-index/2"]
  producer67 --> input67 --> job
  input67 -. schema .-> input_schema67
  producer68["job_source_history_analysis"]
  input68["history_documents"]
  input_schema68["appsec-review/source-history-analysis/2"]
  producer68 --> input68 --> job
  input68 -. schema .-> input_schema68
  producer69["job_svf_alias_analysis"]
  input69["svf_alias_sets"]
  input_schema69["appsec-review/retrieval-index/2"]
  producer69 --> input69 --> job
  input69 -. schema .-> input_schema69
  producer70["job_svf_alias_analysis"]
  input70["svf_alias_scope_coverage"]
  input_schema70["appsec-review/cpp-index-coverage/1"]
  producer70 --> input70 --> job
  input70 -. schema .-> input_schema70
  producer71["job_target_analysis_plan"]
  input71["planning_feedback_cache"]
  input_schema71["appsec-review/target-analysis-proposal/3"]
  producer71 --> input71 --> job
  input71 -. schema .-> input_schema71
  producer72["job_target_analysis_plan"]
  input72["analysis_plan"]
  input_schema72["appsec-review/retrieval-index/2"]
  producer72 --> input72 --> job
  input72 -. schema .-> input_schema72
  producer73["job_target_analysis_plan"]
  input73["analysis_plan_documents"]
  input_schema73["appsec-review/target-analysis-plan/1"]
  producer73 --> input73 --> job
  input73 -. schema .-> input_schema73
  producer74["job_target_catalog"]
  input74["target_artifact_inputs"]
  input_schema74["appsec-review/target-artifact-intake/1"]
  producer74 --> input74 --> job
  input74 -. schema .-> input_schema74
  producer75["job_target_catalog"]
  input75["source_files"]
  input_schema75["appsec-review/retrieval-index/2"]
  producer75 --> input75 --> job
  input75 -. schema .-> input_schema75
  producer76["job_target_catalog"]
  input76["declaration_symbols"]
  input_schema76["appsec-review/retrieval-index/2"]
  producer76 --> input76 --> job
  input76 -. schema .-> input_schema76
  producer77["job_target_catalog"]
  input77["components"]
  input_schema77["appsec-review/retrieval-index/2"]
  producer77 --> input77 --> job
  input77 -. schema .-> input_schema77
  producer78["job_target_catalog"]
  input78["target_documents"]
  input_schema78["appsec-review/retrieval-index/2"]
  producer78 --> input78 --> job
  input78 -. schema .-> input_schema78
  producer79["job_target_catalog"]
  input79["build_units"]
  input_schema79["appsec-review/retrieval-index/2"]
  producer79 --> input79 --> job
  input79 -. schema .-> input_schema79
  producer80["job_target_catalog"]
  input80["catalog_documents"]
  input_schema80["appsec-review/target-catalog/1"]
  producer80 --> input80 --> job
  input80 -. schema .-> input_schema80
  producer81["job_test_coverage"]
  input81["test_coverage"]
  input_schema81["appsec-review/retrieval-index/2"]
  producer81 --> input81 --> job
  input81 -. schema .-> input_schema81
  producer82["job_test_coverage"]
  input82["test_coverage_handoff"]
  input_schema82["appsec-review/test-coverage-handoff/1"]
  producer82 --> input82 --> job
  input82 -. schema .-> input_schema82
  producer83["job_threat_model_generation"]
  input83["generated_dfd"]
  input_schema83["appsec-review/generated-dfd/1"]
  producer83 --> input83 --> job
  input83 -. schema .-> input_schema83
  producer84["job_threat_model_generation"]
  input84["generated_threat_model"]
  input_schema84["appsec-review/generated-threat-model/2"]
  producer84 --> input84 --> job
  input84 -. schema .-> input_schema84
  producer85["job_threat_model_generation"]
  input85["generated_model_evidence"]
  input_schema85["appsec-review/generated-model-evidence/1"]
  producer85 --> input85 --> job
  input85 -. schema .-> input_schema85
  producer86["job_threat_model_generation"]
  input86["generated_model_views"]
  input_schema86["text/markdown"]
  producer86 --> input86 --> job
  input86 -. schema .-> input_schema86
  producer87["job_threat_model_generation"]
  input87["generated_tm7"]
  input_schema87["application/xml+tm7"]
  producer87 --> input87 --> job
  input87 -. schema .-> input_schema87
  producer88["job_threat_model_generation"]
  input88["generated_otm"]
  input_schema88["otm/0.2.0"]
  producer88 --> input88 --> job
  input88 -. schema .-> input_schema88
  producer89["job_threat_model_generation"]
  input89["generated_sarif"]
  input_schema89["application/sarif+json;version=2.1.0"]
  producer89 --> input89 --> job
  input89 -. schema .-> input_schema89
  producer90["job_threat_model_generation"]
  input90["threat_model_documents"]
  input_schema90["appsec-review/threat-model-generation/1"]
  producer90 --> input90 --> job
  input90 -. schema .-> input_schema90
  producer91["job_threat_model_generation"]
  input91["threat_model_observations"]
  input_schema91["appsec-review/retrieval-index/2"]
  producer91 --> input91 --> job
  input91 -. schema .-> input_schema91
  producer92["job_tree_sitter_ast"]
  input92["tree_sitter_ast"]
  input_schema92["appsec-review/tree-sitter-normalizer/1"]
  producer92 --> input92 --> job
  input92 -. schema .-> input_schema92
  producer93["job_tree_sitter_ast"]
  input93["tree_sitter_coverage"]
  input_schema93["appsec-review/tree-sitter-ast/1"]
  producer93 --> input93 --> job
  input93 -. schema .-> input_schema93
  producer94["job_tree_sitter_ast"]
  input94["tree_sitter_node_shards"]
  input_schema94["appsec-review/tree-sitter-normalizer/1"]
  producer94 --> input94 --> job
  input94 -. schema .-> input_schema94
  producer95["job_tree_sitter_ast"]
  input95["generated_source_backing"]
  input_schema95["appsec-review/generated-source-backing/1"]
  producer95 --> input95 --> job
  input95 -. schema .-> input_schema95
  producer96["job_review_intake"]
  input96["review_intake"]
  input_schema96["appsec-review/review-intake/1"]
  producer96 --> input96 --> job
  input96 -. schema .-> input_schema96
  producer97["job_inference_security_review"]
  input97["claim_ledger"]
  input_schema97["appsec-review/ledger-event/1"]
  producer97 --> input97 --> job
  input97 -. schema .-> input_schema97
  producer98["job_inference_security_review"]
  input98["independent_club_verification"]
  input_schema98["appsec-review/independent-club-verification/1"]
  producer98 --> input98 --> job
  input98 -. schema .-> input_schema98
  producer99["job_inference_security_review"]
  input99["scores_and_findings"]
  input_schema99["appsec-review/finding-package/2"]
  producer99 --> input99 --> job
  input99 -. schema .-> input_schema99
  producer100["job_inference_security_review"]
  input100["issue_gate"]
  input_schema100["appsec-review/issue-gate/1"]
  producer100 --> input100 --> job
  input100 -. schema .-> input_schema100
  producer101["job_lean_model_generation"]
  input101["lean_snapshot_inventory"]
  input_schema101["appsec-review/lean-snapshot-inventory/1"]
  producer101 --> input101 --> job
  input101 -. schema .-> input_schema101
  producer102["job_lean_model_generation"]
  input102["lean_generated_sources"]
  input_schema102["appsec-review/lean-generated-source/1"]
  producer102 --> input102 --> job
  input102 -. schema .-> input_schema102
  output0["lean_claim_intake"]
  output_schema0["appsec-review/lean-claim-intake/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["lean_claim_set"]
  output_schema1["appsec-review/lean-claim-set/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->
