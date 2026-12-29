---
title: "Generated DFD and threat model"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_artifact_indexing", "job_ci_configuration_analysis", "job_code_graph_index", "job_cpp_compiled_analysis", "job_dependency_intelligence", "job_evidence_collection", "job_language_build", "job_owasp_control_assessment", "job_review_data_indexing", "job_review_prioritization", "job_security_tagging", "job_target_catalog", "job_threat_model_generation", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Generated DFD and threat model

`job_threat_model_generation` (T-107) builds an overall system-level data-flow diagram (DFD),
per-functional-piece subsystem models, documented roles and security assumptions, STRIDE candidate
threats with deterministic mitigation corroboration, deterministic SVG/Graphviz/Mermaid/Markdown
views, and industry-standard exports (Microsoft Threat Modeling Tool `.tm7` XML and Open Threat
Model `otm.json`) from evidence other jobs already accepted. The original design record is
[dfd-and-threat-model-generation](../architecture/dfd-and-threat-model-generation.md); this page
describes the current implementation.

The output is **generated**. It is not the target owner's document, it is never counted as a
supplied `dfd` or `threat_model`, and it is not direct claim evidence: its authority is
`routing_context`, which guides where a reviewer looks and never satisfies an obligation.

## Enabled in the review graph

`[jobs.job_threat_model_generation.settings] enabled = true` in `appsec-review.toml`. A frozen run
keeps its resolved configuration snapshot, so existing runs retain their original job graph unless
explicitly recreated.

When enabled, the job runs after every producer in the table below, plus
`job_dependency_intelligence`, `job_security_tagging`, `job_ci_configuration_analysis`,
`job_evidence_collection`, `job_code_graph_index`, `job_cpp_symbol_index`, `job_svf_alias_analysis`,
`job_codeql_analysis`, `job_clang_static_analysis`, `job_cpp_compiled_analysis`,
`job_binary_evidence_indexing` and `job_artifact_security_analysis` (scheduling edges,
`SCHEDULE_AFTER`), and before `job_review_data_indexing`, which schedules after it so dataset inventory and
precomputed projection see its published files. `job_inference_security_review` optionally reads an
admitted handoff through `review/behavior.py::load_model`, revalidates the origin, source
references and hashes, and attaches bounded routing context to operation packages while always
retrieving original evidence to establish claim predicates. See the
[current job page](job_threat_model_generation.md) and
[review subsystem](../architecture/review-inference-and-guidance.md).

`job_review_data_indexing` projects the admitted root `dfd.json` and `threat-model.json` documents
(distinct from `pieces/*/dfd.json`) into `threat_boundaries`. Boundary `inside` membership, process
`component_ids`, entry-point `process`, threat `boundary_ids`, mitigation states and resolved
`mitigation.evidence` references are retained. Source ownership links require matching file digests, and citation
links require the hash-pinned producing shard in the admitted index set. Severity remains
`unspecified`, never an invented assessed severity.

## What it reads

Accepted evidence only (`TargetAccess.ACCEPTED_EVIDENCE`): no checkout, no target tree, no model, no
network. Every read is a bounded query of an artifact or index shard bound in an admitted handoff.

| Producer | Output kinds | Required |
| --- | --- | --- |
| `job_target_catalog` | `build_units`, `components`, `source_files`, `declaration_symbols`, `target_documents`, `catalog_documents` (`build-targets.json`: project files and their references) | envelope required; outputs optional |
| `job_artifact_indexing` | `artifact_catalog`, `artifact_relationships` | optional |
| `job_language_build` | `build_actions`, `language_build_receipts` | optional |
| `job_codeql_analysis` | `codeql_observations`, `codeql_plan_and_summary`, `codeql_database` (source archive file list) | optional |
| `job_artifact_security_analysis` | `artifact_security_observations` (targets of security tags) | optional |
| `job_cpp_compiled_analysis` | `cpp_build_graph`, `infer_observations` | optional |
| `job_cpp_symbol_index` | `clangd_symbols` | optional |
| `job_svf_alias_analysis` | `svf_alias_sets` | optional |
| `job_binary_evidence_indexing` | `binary_functions` | optional |
| `job_clang_static_analysis` | `clang_static_observations` | optional |
| `job_code_graph_index` | `code_graph_facts` | optional |
| `job_tree_sitter_ast` | `tree_sitter_ast` | optional |
| `job_dependency_intelligence` | `dependency_context`, `native_spdx` | optional |
| `job_security_tagging` | `tag_assignments` | optional |
| `job_owasp_control_assessment` | `owasp_workbench`, `owasp_control_gaps` | optional |
| `job_ci_configuration_analysis` | `ci_observations`, `ci_findings` | optional |
| `job_evidence_collection` | `static_tool_observations` | optional |
| `job_review_prioritization` | `priority_items` | optional |

An absent, disabled, empty or partial optional input never fails the job: it becomes an input-ledger
row and a `producer-gap/1` record. Reference data comes from `data/reference/threat-model/`
(`interaction-catalog.json`, `threat-templates.json`, `threat-crosswalk.json`, `functional-pieces.json`);
all four SHA-256 digests plus `settings_sha256` are recorded in every document's `origin`.

Graph interactions require a CodeQL-export origin and the existing graph admissibility conditions
(exact location, complete coverage, and an agreeing or uncovered cross-check). Analyzer-only,
partial, disagreeing or otherwise ineligible graph records are excluded with a record-specific gap.
Written-name calls are restricted to catalogued language families (`c` and `cpp` are one family) and
capped by `max_callee_queries` and, for each name, `max_query_rows`. Everywhere else in the
interaction and declaration lanes `max_query_rows` and `max_owasp_records` are batch sizes: the
whole input is read whatever their value.

## Roles, assumptions, STRIDE and subsystem pieces

- **Roles and assumptions**: `dfd.json` and `threat-model.json` carry explicit `roles` (`RoleKind`:
  `unauthenticated_external`, `authenticated_user`, `privileged_administrator`, `service_identity`,
  `local_operator`, `build_automation`, `third_party_system` with trust level and bound
  actors/components/entry points) and security `assumptions` (`AssumptionCategory`:
  `trust_boundary`, `deployment_environment`, `cryptography_key_management`,
  `identity_authentication`, `data_protection`, `external_dependency`, `observability_audit` with
  `AssumptionState` and `impact_if_false`). Every role and assumption cites resolving evidence;
  uncorroborated exposure stays in `unknowns`.
- **STRIDE and mitigations**: `threats.enumerate` evaluates all six STRIDE categories across trust
  boundary crossings and (when `emit_element_stride_threats = true`) processes, data stores and
  external entities. In `generated-threat-model/2`, inspect each `control_assessments` row:
  `expected` is a pinned requirement/failure-mode pair, not evidence. `partially_supported`
  names the established fact and citation IDs; `cannot_verify` names the missing fact and
  supplier. It claims a failure only when the threat's mitigation is `gap_identified`: a verified OWASP
  failure in a function of the threat's own flow, which the mitigation cites.
  `partially_mitigated` means that a control was found in the places named in `established`, not that the
  threat is mitigated. An unmapped question explicitly says why. The
  `context_only` observations on a crossing (including dependency and component signals)
  do not enter its operation citations, control assessment or priority.

Use the [Python or operator MCP lookup](retrieval-mcp.md#manual-interoperability-validation)
`query_dfd_controls` to inspect those records on the accepted `observations/threat-model-stride`
shard. Use the DFD threat or flow ID for the `assessment` view; `boundary_context` accepts a
flow ID only. An empty page or a named supplier is not evidence that the control is present.

For example, `receive-operation-permission` expects `V8.2.1 / FM-AUTHZ-ABSENT` (may the sender use the
operation) and `V8.2.2 / FM-OBJECT-KEY` (may the sender act on the object it names). A guard
elsewhere in the receiver's directory and an advisory on one of its dependencies leave both
assessments `cannot_verify`. Ask the protocol authorization maintainer for the sender-to-action
permission decision before dispatch. A reviewed permission check for a different HTTP route
does not answer the receive question.

- **Overall and per-piece models**: When `emit_piece_models = true`, `assembly.pieces` partitions
  processes, data stores, flows, boundaries, roles, assumptions and threats into higher-level
  functional pieces (such as authentication, API ingress, persistence, outbound integration,
  scripting or build/CI) governed by `functional-pieces.json`, `max_pieces`, `min_piece_elements` and
  `max_threats_per_piece`.

## What it writes

Everything is under
`runs/<run-id>/jobs/job_threat_model_generation/default/attempt_<NNNN>/out/<artifact>/` and is
hash-bound by the handoff. The threats are also written to one retrieval shard,
`observations/threat-model-stride`. Nothing is written to `documents`.

| File | Artifact | Content |
| --- | --- | --- |
| `dfd.json`, `pieces/<slug>/dfd.json` | `generated_dfd` | System-level and per-piece elements, flows, boundaries, roles, assumptions, pieces, unknowns |
| `threat-model.json`, `pieces/<slug>/threat-model.json` | `generated_threat_model` | System-level and per-piece actors, assets, roles, assumptions, entry points, STRIDE threats, unknowns |
| `evidence.json`, `pieces/<slug>/evidence.json` | `generated_model_evidence` | Deduplicated resolving evidence catalog cited by the root model, and the part each piece cites |
| `views/dfd.dot`, `views/dfd.mmd`, `views/dfd-proc-*.mmd`, `views/threat-model.md`, `views/pieces/<slug>.dot`, `.mmd` and `.md` | `generated_model_views` | Graphviz DOT, Mermaid diagrams and Markdown reports for overall and piece models |
| `views/dfd.svg`, `views/threat-model.svg`, `views/pieces/<slug>.svg` | `generated_model_views` | Layered SVG diagrams, only with `emit_svg = true` (off by default) |
| `exports/threat-model.tm7` | `generated_tm7` | Microsoft Threat Modeling Tool v7.x `.tm7` XML export of the whole system |
| `exports/threat-model.otm.json` | `generated_otm` | Open Threat Model (`otm/0.2.0`) JSON export with trust zones, components, dataflows, threats and mitigations |
| `exports/threat-model.sarif.json` | `generated_sarif` | SARIF export of the candidate threats |
| `result.json`, `pieces/<slug>/result.json`, `work/*.json` | `threat_model_documents` | Input ledger, piece manifest, counts, joined gaps, artifact references and canonical working records |
| `threat-model-stride-<fingerprint>.sqlite` | `threat_model_observations` | Index shard of the threats and their control assessments |

All nine artifacts have sensitivity `internal` and authority `routing_context`. All except the index
shard are `artifact_only`. JSON Schemas live in `docs/schemas/threat-model/`.

## Steps

`load.accepted_inputs`, `facts.structure`, `facts.interactions`, `facts.declarations`,
`assembly.dfd`, `assembly.pieces`, `threats.enumerate`, `validation.resolve_citations`,
`publication.render`, `publication.publish_handoff`. All ten units are deterministic. Before
publication all root and per-piece JSON documents are validated against their Draft 2020-12 schemas
and cross-reference rules, `max_core_bundle_kb` is enforced, `.tm7` XML and OTM JSON structure is
verified, and every emitted view/export is re-rendered and compared byte for byte with
`publication.render`.

## Configuration and deployment-inventory policy

`[jobs.job_threat_model_generation.settings]` is a closed key set of `enabled`, 28 bounded integer
limits (`max_*`, `min_piece_elements`, `svg_canvas_max_*`), 7 boolean feature/policy switches
(`emit_element_stride_threats`, `emit_piece_models`, `emit_tm7`, `emit_otm`, `emit_sarif`,
`emit_svg`, `require_deployment_inventory`), and `[...settings.reservation]`.

Until deployment inventory ([T-108](../TODO.md)) is registered, `input_ledger` always records its
`not_registered` state and `dfd.json` / `threat-model.json` retain explicit exposure `unknowns`.
When `require_deployment_inventory = false` (base default), that unregistered future producer does
not force `COMPLETED_WITH_GAPS` when all registered inputs succeed completely; setting
`require_deployment_inventory = true` restores a strict `input_unavailable` gap on every run.

## Reuse, reading the result and manual execution

An accepted attempt is reused when its upstream handoff digests, resolved configuration (including
`settings_sha256`), dataset contract and release identities are unchanged. Operational coverage or
reservation edits follow whole-job recovery rules below.

- **Input ledger** (`result.json` `input_ledger`, and `views/threat-model.md`): one row per declared
  input with `state`, handoff digest, upstream coverage/gap counts and records read.
- **Pieces manifest** (`result.json` `pieces`): slug, kind, element/flow/threat counts and artifact
  paths for each functional subsystem model.
- **Unknowns and gaps**: `unknowns` name missing architectural context and `would_resolve` inputs;
  `result.json` `gaps` joins strict `producer-gap/1` records across units without duplication.

Running by hand remains a **manual live operation** requiring explicit owner authorization and an
existing run with an accepted `job_target_catalog`:

```text
appsec-review --config appsec-review.toml run job_threat_model_generation --run-id RUN_ID --upstream-from-run
```

## Not implemented

- Model elaboration (`elaboration.model_review`), its runtime guidance, receipts and `model` settings.
- Registered deployment inventory producer ([T-108](../TODO.md)) for live listener/service topology.
- Direct inclusion of the generated diagrams and tables in the final report. They are published in a
  separate report by [`job_threat_model_report`](job_threat_model_report.md).

## Verification boundary

Unit tests cover all lanes, assembly, piece partitioning, STRIDE/mitigation rules, SVG/DOT/Mermaid/MD
views, `.tm7`/OTM exporters, downstream indexing projection and the 10-unit job through `JobRunner`
with fixture handoffs. Integration, acceptance and live runs remain manual validation owned by the user.


## Tuning and whole-job recovery: `job_threat_model_generation`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.max_assets` | `5000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_assumptions` | `600` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_boundaries` | `400` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_callee_queries` | `1024` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_core_bundle_kb` | `32768` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_data_stores` | `400` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_declaration_records` | `20000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_entry_points` | `16000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_evidence_refs_per_element` | `16` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_evidence_refs_per_threat` | `12` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_external_entities` | `400` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_flows` | `32000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_link_depth` | `32` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_mitigation_refs_per_threat` | `12` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_owasp_records` | `16000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_pieces` | `64` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_processes` | `400` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_query_rows` | `50000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_render_nodes` | `240` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_roles` | `200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_svg_edges` | `600` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_svg_nodes` | `240` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_threats` | `16000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_threats_per_piece` | `2000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.max_tm7_threats` | `16000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.min_piece_elements` | `1` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.reservation.admission_timeout_seconds` | `600` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.reservation.cpu` | `2` | execution | 1..256; cross-field checks apply |
| `settings.reservation.io_slots` | `1` | execution | 0..256; cross-field checks apply |
| `settings.reservation.memory_mb` | `1024` | execution | positive integer; exact parser/cross-field bounds† |
| `settings.svg_canvas_max_height` | `4800` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.svg_canvas_max_width` | `6400` | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_threat_model_generation/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.emit_element_stride_threats` | Changes selected threat-enumeration rule semantics, not a numeric coverage or execution ceiling. |
| `settings.emit_piece_models` | Changes published per-piece artifact structure and model decomposition, not an operational bound. |
| `settings.emit_tm7` | Changes whether `.tm7` dataset files are emitted in the published artifact contract. |
| `settings.emit_otm` | Changes whether Open Threat Model dataset files are emitted in the published artifact contract. |
| `settings.emit_sarif` | Changes whether SARIF dataset files are emitted in the published artifact contract. |
| `settings.emit_svg` | Changes whether SVG diagram views are emitted in `generated_model_views`. |
| `settings.require_deployment_inventory` | Changes missing-producer gap policy for deployment inventory ([T-108](../TODO.md)). |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.facts.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.assembly.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.threats.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.validation.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publication.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
